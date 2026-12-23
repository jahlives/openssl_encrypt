# openssl_encrypt — On-Disk Format Specification

> **Spec version:** 1.5.1 (2026-12-22) — 1.5.0 plus one reader rule for recipient mode (gitlab#413, security): a
> reader that verifies the signature of a `mode: "asymmetric"` file MUST compare SHA-256 of the decoded payload with
> the signed `hashes.encrypted_hash` before it unwraps the bulk password (§9.2 step 2a). The payload is encrypted
> without associated data under a key that every recipient of the file can derive, so without the comparison a
> co-recipient can replace the payload under an unchanged, valid signature. §9.2 also states that
> `signature.algorithm` is not signature-covered, and §10 is corrected on two points: the comparison is a MUST for
> signed recipient-mode files, and `original_hash` WAS written (inside the signed metadata) on recipient-mode files
> by releases 1.4.0 to 1.4.8 — read from the writer of every release tag; release 1.4.9 writes `encrypted_hash`
> only, and no release wrote neither. The reference did not compare `encrypted_hash` on recipient-mode files before
> 1.4.10 / 1.5.0. No format change: recipient mode stays `format_version` 7.
> **Spec version 1.5.0** (2026-12-13) — 1.4.3 plus one additive envelope field (gitlab#319, security): a cascade
> DEK wrap now carries its own random 32-byte salt in `encryption.cascade_wrap_salt`; the reader derives the wrap's
> cascade master salt from that field and uses the historical fixed literal ONLY when the field is absent (legacy
> files). Rationale: every cascade layer derives its key AND nonce from HKDF(wrap_key, master_salt) and wrap_key is a
> function of the KEK alone, so re-wrapping the same DEK under the same KEK with a different slot-count AAD
> (add-recovery / remove-recovery) reused every layer's (key, nonce). A writer MUST draw a fresh salt for every wrap
> (§14.8); a reader MUST reject a present field that is not exactly 32 bytes and MUST NOT fall back to the fixed salt
> for it (§8.1). The field is excluded from the bulk AAD like `wrapped_dek` (§6.2). On-disk `format_version` remains 14.
> *Amended 2026-12-15 (gitlab#324, hardening; spec version unchanged):* two additive members under
> `encryption.hsm_config` for the HMAC-SHA1 challenge-response family — `pepper_derivation` (`"hkdf-sha256-v1"`:
> the device response is HKDF-SHA256-normalised into a 32-byte pepper; absent = the legacy raw 20-byte response)
> and `device_serial` (the YubiKey the file was encrypted with; selection only, not key material). Both sit inside
> the bulk AAD like the rest of `hsm_config`. §5.6. Every file written before the amendment keeps decrypting.
> *Amended 2026-12-21 (gitlab#355, hardening; spec version unchanged):* a third additive member,
> `encryption.hsm_config.device_tag`, names the device without storing its serial (a salted Argon2id digest of
> the serial). The 1.5 line writes it in place of `device_serial`; the 1.4 line keeps writing `device_serial`;
> every reader accepts either and refuses a file that carries both. Selection only, inside the bulk AAD. §5.6.
> *Amended 2026-12-16 (gitlab#346, reader rule; spec version unchanged):* §3.3 payload decoding is written out
> as an explicit three-step rule and the reference (`crypt_core.payload_decode()`, clean-room decryptor) no
> longer relies on CPython's non-validating `base64` decoder. Behaviour delta for crafted input only: a `=`
> anywhere but the last one or two positions of the quantum holding the first `=` is now rejected instead of
> skipped. Every payload a writer produces (canonical Base64, optionally followed by one LF) decodes as before.
> *Amended 2026-12-16 (gitlab#337, hardening; spec version unchanged):* on the independent-XOR path the
> `rounds` member of `scrypt`, `balloon` and `hkdf` is never consulted (one call each — §5.2), so a recorded
> value above 1 claimed a work factor the key never received. A writer MUST NOT emit `rounds` > 1 for these
> three on that path (§14.4, §14.16); the reference refuses it at encrypt time (CLI: `--scrypt-rounds`,
> `--balloon-rounds`, `--hkdf-rounds` above 1 without `--use-xor-composition`) and its implicit defaults and
> built-in templates record 1. Reader rule unchanged: §5.1 / §5.2 still ignore the member and every existing
> file keeps decrypting (e.g. the §13.1, §13.2, §13.5 and §14.17 files carry `rounds: 10`).
> *Amended 2026-12-17 (gitlab#387, hardening; spec version unchanged):* same class, the `hkdf.algorithm`
> member. On the independent-XOR path the hkdf stage is always HKDF-SHA256 (§5.2) and the member is never
> consulted, so a recorded `sha512` named a hash the key was not derived with. A writer MUST NOT emit a value
> other than `sha256` (or MUST omit the member) for an enabled `hkdf` entry on that path (§14.4, §14.16); the
> reference refuses it at encrypt time and records `sha256` for a template that names another hash. Reader
> rule unchanged: the member stays ignored there and files recording another name keep decrypting. The
> sequential chain honours the member as before (§5.5). Reference note: `rekey --use-xor-composition` now
> writes the sequential chain it names, and a sequential format 13 file rekeyed with its format inherited
> stays sequential.
> *Amended 2026-12-18 (gitlab#389, hardening; spec version unchanged):* a rekey that re-wraps the DEK of an
> envelope file (§8.1) writes a new header, so the two rules above apply to it: on the independent-XOR path the
> reference records `rounds: 1` for an enabled `scrypt` / `balloon` / `hkdf` entry and `algorithm: sha256` for
> `hkdf` where the source header carried `rounds` above 1 (or not an integer) or another hash name, before it derives the new KEK from that header. The
> sequential chain's members are copied unchanged.
> *Amended 2026-12-18 (gitlab#390; spec version unchanged):* (1) writer rule, same class as gitlab#337: on the
> independent-XOR path a negative `rounds` for `scrypt` / `balloon` / `hkdf` is refused like a value above 1
> (only 0, 1 or absent are emitted, §14.4). (2) Reference correction: the sequential chain's `hkdf` stage with
> `rounds` >= 2 (§5.5) failed in the reference at its second round and could not be written; it now runs as
> §5.5 specifies. No existing file is affected (none could be produced); one-round files are unchanged.
> *Amended 2026-12-18 (gitlab#391, hardening; spec version unchanged):* (1) writer rule, the mirror of
> gitlab#337 for the sequential chain: an ENABLED `argon2` / `balloon` / `scrypt` / `hkdf` / `randomx` entry MUST
> carry `rounds` >= 1 or omit the member. With 0 or a negative value the stage's loop does not run while the
> header lists the stage as enabled; the reference now refuses to write that (§14.4). Readers are unchanged
> (§5.5: no round runs, the snapshot is still appended). A rekey that only re-wraps the DEK of a sequential
> envelope file copies the source's sequential members unchanged, such an entry included (as stated for
> gitlab#389). (2) New worked vector §13.66: a sequential `hkdf` stage with 3 rounds after a 2-round `scrypt`
> stage.
> *Amended 2026-12-20 (gitlab#386, clarification; spec version unchanged):* §5.5 now states what the final
> transform is on the SEQUENTIAL path once an `hkdf` stage is active: the cipher-specific encodings do not
> apply (the key is `K`, or `standard_b64(SHA256(K))` when no KDF ran a round) - the behaviour of every file
> written so far, which a reader must reproduce and which is deliberately not corrected. Writer rule (§14.4):
> `fernet` with an enabled sequential `hkdf` stage MUST NOT be attempted; it could never be written, and the
> reference now refuses it with a message instead of failing late. No existing file is affected.
> **Spec version 1.4.3** (2026-09-21) — 1.4.2 plus one correction from the Rust writer interoperability run
> (`FORMAT_1_4_3_RECIPIENT_KEY_ID.md`): `asymmetric.recipients[].key_id` and `asymmetric.sender.key_id` are NOT
> arbitrary opaque labels — they MUST equal the identity fingerprint, which §9.2 now defines completely
> (`openssl_encrypt-identity-fingerprint-v2`: SHA-256 over a domain tag and the length-prefixed KEM algorithm
> name, KEM public key, signature algorithm name and signing public key, rendered as colon-separated lowercase hex
> pairs); the reader selects the recipient entry and resolves the sender by exact string comparison with that
> fingerprint. A Rust writer that emitted placeholder ids produced files whose ML-KEM / wrap-v3 / payload construction
> was correct but which no production reader could open. No format change: on-disk `format_version` remains 14.
> *Evidence note (2026-09-21, amended 2026-12-13; spec version unchanged — no normative format change):* §14.11
> records that a regeneration of the independent Rust writer's recipient-mode artifact under the 1.4.3 rule was
> reported from the clean-room environment as accepted by both production readers. That report is held outside
> this repository (no artifact hash, command log or reader identification is committed here), so §14.18 keeps the
> recipient-mode row at "no" until the evidence is committed.
> **Spec version 1.4.2** (2026-09-19) — 1.4.1 plus three clarifications from the independent Rust writer
> clean-room run (`FORMAT_1_4_2_RUST_WRITER_FOLLOWUP.md`; 25 of 25 deterministic §14.17 vectors byte-exact on its
> frozen pre-exposure implementation, 0 blocking ambiguities, 0 contradictions, 0 missing rules): §9.2 / §14.11
> pin the recipient signature primitive by generation AND wire sizes — CRYSTALS-Dilithium round 3 `Dilithium3`
> under the on-disk name `ML-DSA-65`, public key 1952 bytes, signature 3293 bytes; the 3309-byte FIPS 204 ML-DSA-65
> signature is excluded by size as well as by name; §8.2 / §14.9 declare the Shamir share `created_at` text
> informational and non-canonical (`Z` and `+00:00` are both conforming); §14.17 states the deterministic
> writer-vector count as 24 canonical-profile vectors + wk30 (compatibility profile) = 25. No format change:
> on-disk `format_version` remains 14.
> **Spec version 1.4.1** (2026-09-19) — 1.4 plus three corrections and one clarification exposed by the
> source-blind Python writer rehearsal (`FORMAT_1_4_WRITER_FOLLOWUP.md`; the rehearsal reproduced 23 of 24
> computable §14.17 vectors byte for byte on its frozen first attempt with zero implementation bugs): §14.6
> `layer_info[].cipher` carries the CANONICAL registry name while `cipher_chain` and the HKDF `info` keep the
> literal string; §14.4 the envelope KEK is the §5.5-finalised `key`, not raw `K`; §14.17 states the full
> deterministic-vector scrypt entry (`rounds: 10` is metadata-visible); §8.2 / §14.9 declare Shamir share-file
> JSON whitespace non-normative; §9.2 / §14.11 restate that `key_id` values come from the identity layer. No
> format change: on-disk `format_version` remains 14.
> **Spec version 1.4** (2026-09-19) — 1.3.2 plus the normative **writer / encryption contract** (§14: writer
> profiles and version selection, exact metadata serialisation, every random value, key-derivation policy, the
> forward operations of every mode, the allowed / prohibited combination matrix, refusal rules and the
> deterministic writer-vector method of §14.17 with 31 vectors under `testfiles/format_spec/writer_kat/`), the
> writer coverage matrix (§14.18) and four reader corrections proven by the production writers while
> establishing it (§5.1 zero-round KDF entries; §9.1 PQC data ciphers `aes-siv` / `xchacha20-poly1305` /
> the 1.5.x Threefish form and the HQC status; §11 `hkdf_hash` reader set; §12 line differences). Resolution
> record: `WRITER_SPEC_RESOLUTION.md` (repository root, findings W-*). No format change: on-disk
> `format_version` remains 14.
> **Spec version 1.3.2** (2026-09-18) — 1.3.1 plus one compatibility rule the Rust external-conformance run
> found missing (RF-1, `FORMAT_1_3_2_RF1.md`): the standard-container payload after the `:` is decoded leniently
> (a trailing LF ends every file of the older corpora; §3.3), the metadata region stays strict (§3.2), and §10 now
> states what the reference really does with `encrypted_hash`. No format change.
> **Spec version 1.3.1** (2026-09-18) — 1.3 plus three targeted corrections from the Rust clean-room review
> (`FORMAT_1_3_FOLLOWUP.md`): Appendix A.3 states the pre-v7 rule for `shake256` (and restates blake2b/blake3);
> §13.39 labels its cascade-layer values by chunk index; §4/§5.2/§5.3/§5.4 no longer contradict each other about
> `randomx.hash_len` (consumed) versus `argon2.hash_len` (ignored). No format change.
> **Spec version 1.3** (2026-09-18) — 1.2 plus the maintainer resolution of the Go conformance runs against the
> current and the 1,028-file historical corpus (`CONFORMANCE_*.md`, `HISTORICAL_CONFORMANCE_*.md`; resolution record
> `SPEC_REVIEW_RESOLUTION.md`): the Threefish CTR counter placement (§7.1.3, **[corrected in 1.3]** — affects every
> multi-block Threefish file, current versions included), the sequential key-length rule for AES-SIV and Threefish
> with 32-byte KDF outputs (§5.5), the pre-v7 PBKDF2 round salt and the v3 PBKDF2 count (Appendix A.1, A.3), the
> dropped-stage rule (§5.3), the three XChaCha nonce-format-1 constructions named (§7.1.1), the historical
> signature-key hybrids and simulation payloads (Appendix A.9), seventeen more vectors (§13.49–13.65) and a five-level
> coverage matrix (§13.0).
> **Spec version 1.2** (2026-09-18) — 1.1 plus the resolutions of the independent Go clean-room review
> (`SPEC_REVIEW_HANDOFF.md` at the repository root: findings A-1 … A-9, B-29, B-40, B-54 … B-57), each verified
> against the reference implementation and fixtures before being written here; the corrected XChaCha
> nonce-format-1 rule (§7.1.1); the Shamir share format (§8.2); the Dilithium naming of recipient-mode
> signatures (§9.2); Threefish known answers (§7.1.3); twenty-one more vectors (§13.28–13.48) and the literal
> header bytes of every standard-container vector. Spec 1.1 text that was wrong is marked **[corrected in 1.2]**.
> **Review record:** the Go review is kept unchanged as an independent artifact; it was written from spec 1.1
> alone, before any access to fixtures or source, and future format-version reviews should start from it.
> **Describes:** files written by openssl_encrypt 1.4.x (format_version 14 default) and
> read by 1.4.x and 1.5.x. Where 1.5.x no longer reads something, it is marked
> **[1.4.x only]**.
> **Audience:** anyone implementing an independent **decryptor** (§1–§13) or, since 1.4, an independent
> **encryptor** (§14). This document is
> self-contained: it names every byte, every hash and KDF input, and every default.
> Nothing in it requires reading the openssl_encrypt source. A maintainer-oriented map
> from sections to source files is in Appendix C.
> **Normative range:** format_version **14** and **13** are specified completely.
> **12** (streaming) is specified. Versions 3–11 are described in Appendix A so
> that old files can be read; they are not the main path.
> **Out of scope:** encryption-side behaviour that is neither needed to decrypt nor part of the §14 writer
> contract (command-line defaults, work-factor policy, directory archives, output-file atomicity),
> `rekey`, keystores, plugins, the GUI, detached signatures, and the foreign
> formats (age, OpenPGP) the tool can read.

---

## 1. The decryptor in one page

Given a file and a password (plus, where applicable, a second password for a
hidden container or a PQC private key), a decryptor performs these steps. Each
step is specified in the section named.

```
1  bytes = file contents
2  if armored(bytes):                      bytes = dearmor(bytes)                       (§3.1)
3  if is_hidden(bytes):                    metadata_json, payload = open_hidden(bytes)  (§3.4)
   else:                                   metadata_b64, payload = split at first ':'   (§3.3)
                                           metadata_json = base64_decode(metadata_b64)
4  metadata = parse_json(metadata_json)                                                  (§4)
   v = metadata.format_version            (13 or 14 for this spec; 12 streaming; else Appendix A)
5  if metadata.mode == "asymmetric":       go to §9.2 (PQC recipient mode; its payload is payload_decode(payload), §3.3)
6  if metadata.encryption.algorithm is a PQC hybrid id:   go to §9.1 (same: payload_decode(payload), §3.3)
7  key = derive_key(password, metadata)                                                   (§5)
8  if metadata.encryption.wrapped_dek:     key = unwrap_DEK(key, metadata); aad = envelope_aad(metadata)   (§8, §6.2)
   elif metadata.aead_binding == true:     aad = metadata_b64 bytes                      (§6.1)
   else:                                   aad = none
9  if metadata.streaming.enabled:          plaintext = decrypt_stream(payload, key, aad, metadata)   (§7.3)
   elif metadata.encryption.cascade:       plaintext = decrypt_cascade(payload_decode(payload), key, aad, metadata)  (§7.2, §3.3)
   else:                                   plaintext = decrypt_single(payload_decode(payload), key, aad, metadata)   (§7.1, §3.3)
10 optional plaintext-hash check                                                         (§10)
```

Any authentication failure (AEAD tag, slot MAC, stream trailer HMAC) MUST abort
without output. Metadata is attacker-controlled until the bulk AEAD has verified.

---

## 2. Notation

- `a || b` — concatenation of byte strings. `x[i:j]` — bytes `i` .. `j-1`.
- `uint32_be(n)` — 4-byte big-endian unsigned integer; `uint32_le(n)` little-endian.
- `ascii(n)` — the decimal digits of `n` as ASCII bytes.
- `b64(x)` / `base64_decode(y)` — standard Base64, RFC 4648 §4 (`+`/`/`, `=`
  padding), decoded STRICTLY: only alphabet characters and correct padding,
  no whitespace. Every binary metadata field and the metadata region of a
  standard container use this. The one lenient decoder in this document is
  `payload_decode()` of §3.3 (the non-streaming payload after the `:`).
  Fernet keys use the URL-safe alphabet (§5.5); that is the only other
  exception.
- `SHA256(x)` etc. — the standard hash of `x`, raw digest bytes unless `hex` is
  stated. `SHA3-512`, `BLAKE2b-512`, `BLAKE3` (32-byte default output unless a
  length is given), `SHAKE256(x, n)` — `n` output bytes.
- `HKDF-H(ikm, salt, info, len)` — RFC 5869 extract-then-expand with hash `H`;
  `salt = none` means the RFC default (a string of `HashLen` zero bytes).
- `HMAC-SHA256(key, msg)`, `AES-256-GCM-decrypt(key, nonce, ct || tag, aad)` —
  standard AEAD with a 16-byte tag appended to the ciphertext; a tag mismatch is
  an authentication failure.
- `Argon2id(secret, salt, time_cost, memory_cost, parallelism, hash_len)` —
  RFC 9106 Argon2id; `memory_cost` in KiB. `scrypt(password, salt, n, r, p, dklen)`
  — RFC 7914.
- `JSON(obj, sort_keys, separators (",", ":"), ensure_ascii)` — the exact
  serialisation produced by Python's `json.dumps` with those arguments, which is
  fully determined by these rules (A-5):
  - object keys sorted by Unicode code point of the key string; no whitespace
    anywhere; `,` between members and `:` between key and value;
  - strings: `"` → `\"`, `\` → `\\`, U+0008/0009/000A/000C/000D →
    `\b` `\t` `\n` `\f` `\r`, every other code point below U+0020 →
    `\u00XX`; `/`, `<`, `>`, `&` are NOT escaped. With `ensure_ascii` every
    code point above U+007E is written as `\uXXXX` (UTF-16 surrogate pairs
    above U+FFFF); §9.2's `ensure_ascii = false` variant writes them as UTF-8;
  - **numbers are integers only**, rendered in decimal with no sign for
    non-negative values, no leading zeros, no fraction, no exponent. The writer
    never emits a non-integer number anywhere in metadata (every numeric field
    is declared `integer` in the metadata schemas; no fixture carries a float).
    A reader MUST reject a non-integer number (fraction, exponent, `NaN`,
    `Infinity`) in any subtree it canonicalises (§6.2, §8.1, §9.2) instead of
    reproducing Python's float formatting;
  - `true`, `false`, `null`; the result is encoded as UTF-8.
  Where a section says the AAD is "the literal bytes from the file", no
  re-serialisation may be used.
- **Text encoding (A-8).** Wherever this document concatenates a *password*,
  *second password*, *passphrase*, *recovery code* or any other user-supplied
  text with byte strings, the text is its **UTF-8 encoding with no Unicode
  normalisation** (no NFC/NFD, no case folding, no trimming): exactly the code
  points the application received. The reference encodes `str` passwords with
  `utf-8` and never calls a normaliser; the CLI strips only the trailing
  newline of a password read from a file or descriptor. The same rule applies
  to JSON string values used as derivation inputs (`kdf_config.hkdf.info`,
  cipher names in HKDF info strings). A password whose NFC and NFD forms differ
  therefore yields two different keys; §13.41 publishes the pre-image for
  `café` (U+00E9, NFC).
- **Base64 text as a key.** Where §5.5 or §9.2 designates a 44-character
  Base64 string as a key, the key is those 44 ASCII bytes themselves; nothing
  decodes, slices or hashes them unless the section says so.
- "Metadata insertion order" — the key order of the JSON object as written in
  the file. It matters only where a section says so.
- MUST / MUST NOT / SHOULD / MAY as in RFC 2119.

---

## 3. Containers and transport encoding

A decryptor first turns the bytes it was given into the pair
*(metadata JSON, payload bytes)*. Three layers may be involved, always in this
order: optional ASCII armor → container detection → either the standard or the
hidden container.

### 3.1 ASCII armor (optional outer layer)

Armor is a pure, keyless transport wrapper. Detection: after stripping leading
whitespace, the data starts with `-----BEGIN OPENSSL-ENCRYPT ` (the reference
implementation sniffs the first 256 bytes). Grammar:

```
-----BEGIN OPENSSL-ENCRYPT <LABEL>-----
[Key: value header lines, terminated by one blank line]   (optional, never written; rule below)
<base64, 64 characters per line, last line may be shorter>
=XXXX                                                     (optional CRC-24 line)
-----END OPENSSL-ENCRYPT <LABEL>-----
```

- `<LABEL>` is `MESSAGE` for ciphertext (`SIGNATURE` is used for detached
  signatures, which are out of scope). The END marker MUST carry the same label.
- Line endings `\r\n` and `\r` are normalised to `\n`; every line is stripped.
- Header lines (A-7): before the first blank line and before the first body
  line, a line that contains both a `:` and a space is a header line and is
  skipped, as is every following line until the blank line; a Base64 body line
  can contain neither character, so the two are never confused. The writer
  never emits headers; a reader MAY reject them.
- Body lines are concatenated and decoded as standard Base64 (RFC 4648 §4,
  padded, alphabet-validated).
- The CRC line is `=` followed by exactly 4 Base64 characters encoding the
  3-byte big-endian CRC-24 of the **decoded payload**, with OpenPGP parameters
  (RFC 4880 §6.1): `init = 0xB704CE`, `poly = 0x1864CFB`, 24-bit, MSB-first.
  If present it MUST match; if absent the reference reader performs no check.
- The result of de-armoring is exactly the raw container bytes; everything
  below applies to them unchanged. Armoring a hidden container removes its
  indistinguishability but changes nothing else.

### 3.2 Container detection

There is no magic byte for the hidden container by design. The reference
reader classifies a file with this rule (`looks_like_legacy`):

```
looks_like_standard(data):
    colon = index of first 0x3A (':') in data
    if colon <= 0:                                   return False
    candidate = data[:colon]
    if len(candidate) % 4 != 0:                      return False
    if candidate !~ ^[A-Za-z0-9+/]+={0,2}$:          return False
    decoded = base64_decode(candidate, strict)       (failure → False)
    return decoded[0] == '{'

is_hidden(data) = len(data) >= 60 and not looks_standard(data)
```

Files shorter than 60 bytes are never hidden. A caller MAY force either parser.
The metadata region is therefore STRICT by construction: a whitespace byte,
a stray character or a missing pad before the first `:` makes the file fail
detection (it is then parsed as a hidden container and rejected). The
leniency of §3.3 never applies before the `:`.

### 3.3 Standard container

```
┌──────────────────────────┬──────┬────────────────────────────────┐
│ Base64(metadata JSON)     │ ':'  │ payload                        │
└──────────────────────────┴──────┴────────────────────────────────┘
```

- The metadata region is everything before the **first** `:`; decode it as
  standard Base64 and parse as UTF-8 JSON (§4). The reference reader scans in
  8 KiB blocks and rejects files whose separator does not appear within 2 MiB.
- The **exact bytes** of the metadata region (the Base64 text, without the
  `:`) are the value `metadata_b64` used as AEAD associated data in §6. A
  decryptor MUST keep those bytes; re-serialising the JSON does not reproduce
  them.
- Payload encoding depends on the file:
  - **single-cipher and cascade** (`streaming` block absent): the payload is
    standard Base64 of the ciphertext blob; decode it first (§7.1, §7.2);
  - **streaming** (`metadata.streaming.enabled == true`): the payload is raw
    binary starting with the magic `OESC` (§7.3).

**Payload decoding (`payload_decode`, RF-1, [added in 1.3.2]).** The payload
region is every byte after the first `:` up to end of file. For a
non-streaming file it is Base64 text, and the reference decodes it with the
rule below, implemented explicitly as `crypt_core.payload_decode()` and
identical on 1.4.x and 1.5.x. [Until gitlab#346 the reference handed the
region to Python's NON-validating `base64.b64decode`, whose historical
tolerance happened to match the rule; CPython 3.13.x narrowed that decoder
("Incorrect padding after the padded final quantum"), so the rule is now
written out and the final decode is strict. No file a writer produces
decodes differently.]

```
payload_decode(region):
    1. every byte that is not one of the 64 alphabet characters A–Z a–z 0–9 + / and not '=' is DISCARDED,
       wherever it occurs (leading, embedded or trailing: LF, CR, space, TAB, NUL, punctuation …)
    2. the remaining characters are decoded in 4-character quanta; the final quantum MUST be correctly
       padded with '=' (a missing pad is rejected: "Incorrect padding"; so is a '=' anywhere but the last
       one or two positions of a complete quantum [stated explicitly for gitlab#346])
    3. decoding stops at the quantum containing the FIRST '='; that quantum MUST be complete and padded
       (`xx==` or `xxx=`, else the payload is rejected -- an earlier malformed pad is never skipped); any
       characters after it (further '=' or alphabet characters) are ignored. A payload whose length is a
       multiple of 3 has no pad, so every alphabet character it contains is decoded.
```

What writers produce: the current 1.4.x and 1.5.x library and command-line
writers emit canonical Base64 and nothing else. Files written by earlier
tool chains end with exactly ONE `0x0A` after the payload: every fixture
corpus of this repository produced up to 2026-07 does (1,030 historical
files; 15 of the 60 standard containers under `format_spec/`, spanning
format versions 3, 5, 7, 9, 13 and 14, listed in `FORMAT_1_3_2_RF1.md`).
Such files are valid. `payload_decode()` applies to every Base64-encoded
non-streaming payload of a standard container: ordinary single-cipher,
cascade, PQC-hybrid (§9.1) and recipient-mode (§9.2) files alike (the
reference reads all of them through the same decoder line; binary metadata
fields stay strict `base64_decode()`). A reader MUST therefore accept exactly one trailing
LF after the payload; a reader SHOULD accept any trailing ASCII whitespace
(the reference accepts far more, per the rule above, but no writer relies on
it) and MUST reject a missing pad. The tolerance is a property of the Base64
payload only: the metadata region is strict (§3.2), the streaming payload of
§7.3 is raw bytes read from the end of the file (a trailing LF corrupts its
trailer and the file is rejected), and the hidden-container body of §3.4 is
raw bytes.

### 3.4 Hidden ("whitened") container, profile 1

The whole header is encrypted and length-whitened so the file is
indistinguishable from random bytes. No version byte is stored; the profile
version is part of the domain strings below.

```
┌──────────┬───────────┬──────────────┬────────────────────┬──────────┬────────┐
│ salt     │ nonce     │ whitened_len │ header_region      │ auth     │ body   │
│ 16       │ 24        │ 4            │ header_len bytes   │ 16       │ rest   │
└──────────┴───────────┴──────────────┴────────────────────┴──────────┴────────┘
offset 0    16          40             44                   44+L       60+L
```

**Outer key.** Two modes, selected by whether a non-empty second password was
given:

```
DOMAIN_KEYLESS = b"oe-hidden-header/keyless/v1"
DOMAIN_KEYED   = b"oe-hidden-header/keyed/v1"

keyless:  okey = HKDF-SHA512(ikm = salt, salt = DOMAIN_KEYLESS, info = b"outer-key", len = 64)

keyed:    m = SHA3-512(DOMAIN_KEYED || salt || second_password)
          repeat 100 000 times:  m = SHA3-512(m || salt)
          repeat 5 times:        m = Argon2id(secret = m, salt = salt, time_cost = 3,
                                              memory_cost = 131072 KiB, parallelism = 4, hash_len = 64)
          m = scrypt(password = m, salt = salt, n = 2^15, r = 8, p = 1, dklen = 64)
          okey = HKDF-SHA512(ikm = m, salt = salt, info = DOMAIN_KEYED || b"|final", len = 64)

stream_key = okey[0:32]      len_key = okey[32:64]
```

**XChaCha20 keystream** used below (both for the length field and for keyless
header decryption), with `nonce` the 24-byte file nonce:

```
subkey       = HChaCha20(key, nonce[0:16])
chacha_nonce = 8 zero bytes || nonce[16:24]              (16-byte ChaCha20 nonce, counter 0)
keystream(key, nonce, n) = ChaCha20(subkey, chacha_nonce) applied to n zero bytes
```

**Length.**  `header_len = uint32_be(whitened_len XOR keystream(len_key, nonce, 4))`.
The reader MUST reject `header_len > 64 MiB` or a length that does not fit the
file (keyed mode: treat as authentication failure).

**Header region.**

```
keyed:    aad = salt || nonce || whitened_len                (the first 44 bytes verbatim)
          header_bytes = XChaCha20-Poly1305-decrypt(stream_key, nonce,
                              ciphertext = header_region || auth, aad)
          (auth is the 16-byte Poly1305 tag; XChaCha20-Poly1305 = HChaCha20 subkey from
           nonce[0:16], IETF ChaCha20-Poly1305 with nonce 4 zero bytes || nonce[16:24])
keyless:  header_bytes = header_region XOR keystream(stream_key, nonce, header_len)
          (auth is 16 random decoy bytes and MUST be ignored)
```

`header_bytes` is the **raw metadata JSON** (not Base64, no `:`). `body` is
the **raw** payload: for single-cipher and cascade files it is the ciphertext
blob **without** the Base64 layer of the standard container; for streaming
files it is the `OESC` stream. From here on, decryption is identical to the
standard container with `metadata_b64 = Base64(header_bytes)` (this is the
value the reference implementation uses as AEAD associated data for hidden
files, since the Base64 form is re-created in memory).

---

## 4. The metadata object

UTF-8 JSON. Field order is only significant where §6.1 applies (the AAD uses
the file's bytes, not a re-serialisation). Schema for format_version 12–14
(symmetric mode):

```jsonc
{
  "format_version": 14,                  // int, REQUIRED
  "mode": "symmetric",                   // "symmetric" | "asymmetric" (§9.2)
  "derivation_config": {                 // REQUIRED
    "salt": "<b64, 16 bytes>",
    "hash_config": { "sha3_512": {"rounds": 10000}, "blake3": {"rounds": 10000}, "sha256": {"rounds": 0}, … },
    "kdf_config":  { "argon2": {"enabled": true, "time_cost": 3, "memory_cost": 65536, "parallelism": 4, "hash_len": 32, "type": 2, "rounds": 10},
                     "randomx": {"enabled": true, "rounds": 10, "mode": "light", "height": 1, "hash_len": 32},
                     "scrypt": {"enabled": false}, … }
  },
  "hashes": {},                          // {} on current files; may hold original_hash / encrypted_hash (§10)
  "encryption": { … },                   // §4.1
  "aead_binding": true,                  // present and true on every AEAD-cipher file written today (§6)
  "xor_mode": "independent",             // "independent" | "sequential"; stamped on every v13/v14 file (§5.1)
  "encrypted_at": "2026-07-10T11:09:28Z",// informational
  "streaming": { … }                     // only on streaming files (§7.3)
}
```

Absent hash stages may be omitted or written with `rounds: 0`; both mean
"not applied". `kdf_config` may also carry `kdf_flag_variant` (`"loud"` |
`"quiet"`), relevant only to sequential files with a `pbkdf2` stage (§5.5). KDF entries with `enabled: false` may carry stale parameters;
ignore them. `argon2.hash_len` is informational and IGNORED by the derivation
on both paths: the Argon2 output length is always the cipher's `key_length`
(§5.2, §5.3). `randomx.hash_len`, when present, is consumed by the RandomX
stage exactly as §5.2 / §5.3 state; when absent it defaults to `key_length`.
The two members are not equivalent **[corrected in 1.3.1]**.

### 4.1 `encryption`

Single cipher:

```jsonc
"encryption": { "cascade": false, "algorithm": "aes-gcm", "encryption_data": "aes-gcm",
                "pq_security_bits": 128, "xchacha_nonce_format": 2 }
```

- `algorithm` — §7.1 table (single-cipher ids) or a PQC hybrid id (§9.1).
- `encryption_data` — the data cipher of a PQC hybrid file; ignored otherwise.
- `pq_security_bits` — informational.
- `xchacha_nonce_format` — 2 on every XChaCha file written by 1.4.x/1.5.x; absent means 1 (§7.1.1).

Cascade:

```jsonc
"encryption": { "cascade": true, "cipher_chain": ["aes-256-gcm", "chacha20-poly1305"],
                "hkdf_hash": "sha256", "cascade_salt": "<b64, 32 bytes>",
                "layer_info": [{"cipher": "aes-256-gcm", "key_size": 32, "tag_size": 16}, …],
                "total_overhead": 32, "pq_security_bits": 128 }
```

Envelope fields (`wrapped_dek`, `dek_slot_count`, `dek_slots`,
`dek_slots_mac`, `cascade_wrap_salt`) are additive under `encryption` (§8). Pepper fields
(`hsm_plugin`, `hsm_config`, `pepper_plugin`, `pepper_name`,
`pepper_wrap_version`) are described in §5.6. PQC single-keypair fields
(`pqc_public_key`, `pqc_private_key`, `pqc_key_encrypted`, `pqc_key_salt`,
`pqc_sig_hkdf_salt`, `pqc_keystore_key_id`) are described in §9.1.

### 4.2 Version-specific differences within the normative range

| Version | Differences from 14 |
|:-------:|---------------------|
| 14 | reference shape above; TLV seed and always-independent derivation (§5.2) |
| 13 | `xor_mode` selects the derivation; seed is `SHA256(password || salt)` (pepper concatenated into the password); per-component salts as in v14 |
| 12 | streaming version of the 1.4.x line before v14; always independent; **shared** component salt; no `xor_mode` field |

Older shapes (v3 flat, v4–v11 nested) are in Appendix A.

---

## 5. Key derivation from the password

### 5.1 Inputs and routing

From `derivation_config`:

```
salt        = base64_decode(derivation_config.salt)                  (16 bytes on all current files)
hash_config = derivation_config.hash_config                           ({name: {"rounds": n}} ; a bare int n is also accepted)
kdf_config  = derivation_config.kdf_config                            ({name: {"enabled": bool, ...params}})
rounds(name)  = hash_config[name].rounds, 0 if absent            (a bare integer value is the rounds count)
enabled(name) = kdf_config[name].enabled == true, false if absent   — every KDF EXCEPT pbkdf2
pbkdf2_rounds = kdf_config.pbkdf2.rounds   if kdf_config.pbkdf2 is an object
              = 1                          if kdf_config.pbkdf2 is the JSON boolean true (Appendix A.6)
              = hash_config.pbkdf2_iterations on a v1–v3 FLAT file (the member nested inside the flat hash_config;
                the top-level pbkdf2_iterations is NOT read — Appendix A.1), else 0
active(pbkdf2) = pbkdf2_rounds > 0         (B-54: pbkdf2 entries have no `enabled` member and it is never consulted)
pepper      = the hardware/remote pepper bytes if the file requires one (§5.6), else absent
key_length  = per encryption.algorithm (§5.5)
```

Which derivation runs:

```
xor_mode = metadata.get("xor_mode", "sequential")
if xor_mode == "independent" or format_version in (11, 12) or format_version >= 14:
    key = INDEPENDENT_XOR(...)                                         (§5.2)
else:
    key = SEQUENTIAL(...)                                              (§5.3)   — v13 with xor_mode "sequential", v8–v10 (Appendix A)
```

Every file written by 1.4.x and 1.5.x is v14 (independent) or v13; a v13 file
carries an explicit `xor_mode`. v12 files are always independent, whatever the
field says.

**Shape of `hash_config` / `kdf_config` (Go conformance finding F-8).** The
set of entries written varies by *writer*, not by `format_version`: 1.4.x
writes every hash stage (zero rounds included) and every KDF with its full
parameter set even when `enabled: false`; 1.5.x writes only a subset and a
disabled entry as `{"enabled": false}` with no parameters (§13.21). A reader
MUST therefore treat an absent stage as `rounds 0`, an absent KDF as
disabled, and MUST NOT require parameters on a disabled entry, while
preserving the literal header bytes for the AAD (§6.1).

Only these hash stages exist. Rounds recorded under any other key
(`sha384`, `sha224`, `sha3_384`, `sha3_224`, `blake2s`, `shake128`) never
affected any key on any release and MUST be ignored:

| stage      | function                      | output bytes |
|------------|-------------------------------|:------------:|
| `sha256`   | SHA-256                       | 32 |
| `sha512`   | SHA-512                       | 64 |
| `sha3_256` | SHA3-256                      | 32 |
| `sha3_512` | SHA3-512                      | 64 |
| `blake2b`  | BLAKE2b, 64-byte digest       | 64 |
| `blake3`   | BLAKE3                        | 32 (independent) / 64 (sequential, keyed) |
| `shake256` | SHAKE256 with 64-byte output  | 64 |
| `whirlpool`| Whirlpool **[1.4.x only]**    | 64 |

KDF stages: `argon2`, `scrypt`, `balloon`, `hkdf`, `randomx`, and `pbkdf2`
(sequential path only, no longer written). **Activation rule (B-54):** a KDF
other than pbkdf2 runs iff `enabled` is exactly `true`; `rounds > 0` alone
never activates it. `pbkdf2` runs iff `pbkdf2_rounds > 0`, whatever else its
entry contains (§13.4, §13.11, §13.12 carry `{"rounds": n}` with no `enabled`).
An entry with `enabled: true` and `rounds: 0` is writable on the sequential
path: the stage runs zero rounds, still appends its accumulator snapshot
(§5.3 step 3) and does **not** count as key stretching (§5.5) — EXCEPT
`randomx`, which counts as stretching even with zero rounds (the reference
sets the flag after its loop). On the independent path **[corrected in 1.4]**:
an `argon2` or `randomx` entry with `rounds` < 1 MUST be rejected (the
reference raises "rounds must be an integer >= 1 on the independent path"
on both lines, and its writers refuse to produce one); the `rounds` member
of `scrypt`, `balloon` and `hkdf` is NOT consulted on the independent path
(one scrypt call, one Balloon call — A-9 — one HKDF derive, whatever the
value), so a reader MUST accept `scrypt` / `balloon` entries with `rounds:
0` — the reference writers emit them when asked and the reference reads
them (verified by round trip on both lines; spec 1.1–1.3.2 wrongly said the
reference rejects them). §14.4 states what a writer emits. **[amended
2026-12-16, gitlab#337]** A reader MUST equally accept `rounds` > 1 for
these three on the independent path — the member is inert, and many §13
and §14.17 files carry `rounds: 10`; §14.4 now forbids a WRITER to
emit it (the reference refuses at encrypt time and records 1). **[amended
2026-12-17, gitlab#387]** The same holds for `hkdf.algorithm` on the
independent path: the stage is HKDF-SHA256 whatever the member says
(§5.2), so a reader MUST ignore it there and MUST accept any recorded
name; §14.4 forbids a writer to emit anything but `sha256`.

### 5.2 Independent-XOR derivation (format_version 14, 13 with `xor_mode: "independent"`, 12, 11)

Every component is computed from the same 32-byte input `x` and the results
are XORed. Order is irrelevant.

**Step 1: the seed `x`.**

```
v >= 14:   LP(b) = uint32_be(len(b)) || b
           x = SHA256( LP(password) || LP(salt) || LP(pepper or empty) )       (pepper field always present)
v <  14:   pw' = password || pepper   if a pepper is present, else password
           x = SHA256( pw' || salt )
```

**Step 2: per-component salt.**

```
v >= 13:   cs(name) = HKDF-SHA256(ikm = salt, salt = none, info = b"openssl_encrypt.indep-xor.v13.salt:" || name, len = len(salt))
v <  13:   cs(name) = salt                                            (shared; identical duplicate stages would cancel)
```

`name` is the stage/KDF name exactly as in the tables (`sha256`, `blake3`,
`argon2`, …).

**Step 3: components.** `N(b) = b` if `len(b) == key_length`, else
`HKDF-SHA256(ikm = b, salt = none, info = b"v10_xor_normalize", len = key_length)`.

```
C0 = N(x)                                                            always present

for each hash stage h with rounds(h) > 0:
    cur = x || cs(h)
    repeat rounds(h) times:  cur = H_h(cur)                          (unkeyed; blake3 = 32-byte output; shake256 = 64 bytes)
    C_h = N(cur)

for each KDF k with enabled(k):   (input is the 32-byte x; salt is cs(k))
  argon2:   type = kdf_config.argon2.type: "i" → Argon2i, "d" → Argon2d, anything else (incl. the integer 2 the tool writes) → Argon2id
            time_cost (default 2), memory_cost KiB (default 102400), parallelism (default 8), rounds (default 1)
            ONLY the members time_cost, memory_cost, parallelism, rounds and type are read; any other member of the entry
            (e.g. the `time` / `memory` names some tool paths write, or `hash_len`) is IGNORED and the default applies.
            rounds MUST be an integer >= 1: the writer never produces `rounds: 0` on this path (it fails) and a reader MUST
            reject it rather than derive C_argon2 = x from an empty loop.
            cur = x;  s = cs(argon2)
            repeat rounds times:  cur = Argon2(type)(secret = cur, salt = s, time_cost, memory_cost, parallelism, hash_len = key_length);  s = cur[0:32]
            C_argon2 = cur
  scrypt:   C_scrypt = scrypt(password = x, salt = cs(scrypt), n (default 32768), r (default 8), p (default 1), dklen = key_length)
            (rounds is ignored; a single call)
  balloon:  space_cost (REQUIRED at v ≥ 14; default 16 below), time_cost (default 20), delta (default 4)
            b = Balloon(password = hex(x) as ASCII text, salt = cs(balloon), space_cost, time_cost, delta)      (Appendix B, ONE instance;
                                                                                                                `rounds` is stored but ignored on this path — A-9, §13.5 records rounds 10)
            C_balloon = b if len(b) == key_length else HKDF-SHA256(ikm = b, salt = cs(balloon), info = b"balloon-hkdf-expand", len = key_length)
  hkdf:     C_hkdf = HKDF-SHA256(ikm = x, salt = cs(hkdf), info = UTF-8(kdf_config.hkdf.info) if present else b"independent-xor-hkdf", len = key_length)
            (SHA-256 regardless of any "algorithm" field; rounds ignored)
  randomx:  rounds (default 1), mode (default "light"), height (default 1), hash_len (default key_length; consumed, see §5.7:
            the round output is RandomX's 32-byte hash cut to hash_len, so at most 32 bytes even when hash_len > 32)
            cur = x;  s = cs(randomx)
            repeat rounds times:  cur = RandomX_KDF(cur, s, mode, hash_len)   (§5.7);  s = cur[0:32]
            C_randomx = N(cur)                                                  (N() brings any hash_len back to key_length)
```

`pbkdf2` is never a component of this path, even if `kdf_config.pbkdf2` is
present (such files were written by older releases; the rounds are ignored).

**Step 4: combine and finalise.**

```
K = C0 XOR C_h1 XOR … XOR C_k1 XOR …          (all of equal length key_length)
key = FINAL(K)                                 (§5.5)
```

### 5.3 Sequential derivation (format_version 13 with `xor_mode: "sequential"`)

A chain in which each stage consumes the previous stage's output, plus an XOR
accumulator of normalised snapshots. `N()` is as in §5.2.

**Step 1: accumulator seed.**

```
acc = [ N( SHA256(password || salt) ) ]                (no pepper here)
```

**Step 2: hash stages (`multi_hash_password`).** Runs only if at least one
hash stage has rounds > 0; otherwise `password' = password || salt || (pepper or empty)`
exactly (no padding, and `acc` stays `[acc0]`).

The buffer rule, normative (A-1; **[corrected in 1.2]** — spec 1.1 was
ambiguous between "grow", "truncate" and "replace"; the reference has always
truncated, the buffer length never changes):

```
init = password || salt || (pepper or empty)                 (password bytes per §2)
if rounds(blake3) > 0 and v >= 7:   L = max(64, len(init))    (the ONLY case with zero padding)
else:                               L = len(init)             (exact size, however short; blake3 at v <= 6: Appendix A.5)
buf = init || (L - len(init)) zero bytes                      L is FIXED for the whole step: buf never grows or shrinks
for each stage h in hash_config KEY ORDER as written in the file, with rounds(h) > 0:
    for i in 0 .. rounds(h)-1:
        out = D_h(buf, i)                                     (digest of ALL L bytes; per-stage D_h below)
        n   = min(len(out), L)
        buf[0:n] = out[0:n]                                   (longer digest: TRUNCATED to L; shorter digest: only its own
                                                              length is overwritten and buf[n:L] is UNCHANGED)
    acc.append( N(buf) )                                      (all L bytes, after the stage's last round)
password' = buf                                               (all L bytes; this is the chained value)
```

Per-stage digest `D_h(buf, i)`:

```
sha256 / sha3_256:  H(buf)                                                     (32 bytes)
sha512 / sha3_512:  H(buf)                                                     (64 bytes)
blake2b:            k = SHA256(salt || ascii(i)) if i == 0 else buf[0:32];  BLAKE2b(buf, key = k[0:32], digest 64)
blake3:             k = same rule;                                          BLAKE3(buf, key = k[0:32], 64-byte output)
shake256:           m = SHA256(salt || ascii(i)) if i == 0 else buf[0:32];  SHAKE256(buf || m, 64)
whirlpool:          Whirlpool(buf)  [1.4.x only]                               (64 bytes)
```

`buf[0:32]` in the keyed-stage rules is the first **min(32, L)** bytes: when
`L < 32` the round key of blake2b and the suffix `m` of shake256 are the
whole, short buffer, used as-is (BLAKE2b accepts any key length up to 64;
§13.49 uses an 18-byte buffer). A blake3 stage never meets this case because
it forces `L >= 64`.

Consequences a decryptor must reproduce: with the 20-byte password of §13
and a 16-byte salt, `L = 36` unless blake3 runs, so a SHA-512 digest is cut to
its first 36 bytes (§13.28); a SHA3-256 digest then overwrites only
`buf[0:32]` and `buf[32:36]` keeps the previous stage's bytes (§13.29); with
blake3 present `L = 64` and a SHA-256 digest leaves `buf[32:64]` unchanged
(§13.3). Version gates: the zero padding exists for `v >= 7` (releases since
1.3.5); Appendix A.5 gives the `v <= 6` blake3 rule (same truncation, no
padding). The rule is identical on 1.4.x and 1.5.x.

**Step 3: KDF stages**, in this fixed order: `argon2 → balloon → scrypt → hkdf → randomx → pbkdf2`, each only if active per §5.1 (`enabled == true`; for pbkdf2 `pbkdf2_rounds > 0`). `p` is the current chained value (initially `password'`).

```
round salt rule (all except randomx):  s_0 = salt;  s_i (i ≥ 1) = p[0:16]  where p is the value entering round i
argon2:   type: integer 2 → Argon2id, 1 → Argon2i, 0 → Argon2d; any other value, including the strings "id" / "i" / "d" and absence → Argon2id
          (unlike §5.2, where the string "i" selects Argon2i); time_cost 3, memory_cost 65536 KiB, parallelism 4 (defaults); rounds (default 1)
          for i in rounds: p = Argon2(type)(secret = p, salt = s_i, time_cost, memory_cost, parallelism, hash_len = key_length)
balloon:  time_cost 3, space_cost 65536, parallelism 4 (defaults); rounds (default 1)
          for i in rounds: p = BalloonM(password = p, salt_text = repr(s_i), space_cost, time_cost, parallel_cost = parallelism, delta = 3)   (Appendix B)
          (repr(s_i) is the Python byte-string literal of the salt, e.g. b'\x8c\x01…', encoded as UTF-8 — this quirk is normative)
scrypt:   n, r, p REQUIRED (no defaults); rounds (default 1)
          for i in rounds: p = scrypt(password = p, salt = s_i, n, r, p, dklen = 32)                (always 32 bytes, even for 64/128-byte keys)
          n MUST be a power of two >= 2 and r, p >= 1; otherwise the stage is DROPPED (rule below; §13.64 has n = 0)
hkdf:     algorithm = kdf_config.hkdf.algorithm (sha256 default; sha224/384/512 allowed); info = kdf_config.hkdf.info or b"openssl_encrypt_hkdf"; rounds (default 1)
          for i in rounds: p = HKDF-algorithm(ikm = p, salt = s_i, info, len = key_length)
randomx:  s_0 = SHA256(salt || p[0:16] || b"randomx_salt")[0:16];  s_i (i ≥ 1) = p[0:32]
          for i in rounds: p = RandomX_KDF(p, s_i, mode, hash_len)   (§5.7; hash_len consumed, default key_length, output ≤ 32 bytes)
pbkdf2:   rounds = pbkdf2_rounds (§5.1: object form; boolean true = 1 round; v3 top-level); active iff rounds > 0
          for i in rounds: p = PBKDF2-HMAC-SHA256(password = p, salt = s_i, iterations = 1, dklen = key_length)
after each ACTIVE KDF stage (even one whose rounds is 0):  acc.append( N(p) )
```

**Zero rounds [amended 2026-12-18, gitlab#391].** A reader MUST treat an
active stage whose `rounds` is 0 or negative as shown above: no round runs
and the stage's snapshot is still appended. A writer MUST NOT emit such an
entry (§14.4) - the header would list a KDF the key never received. (For
`hkdf` the stage's effect on the final key encoding, tracked as gitlab#386,
is independent of the round count.) §13.66
is the worked vector for a stage with several rounds (`hkdf` × 3 after
`scrypt` × 2: every round after the first takes `p[0:16]` as its salt).

**Dropped stages (HF-14).** The reference reader drops a sequential KDF
stage when the stage's own code raises a `ValueError` or `TypeError` from the
recorded parameters (the writer failed identically and wrote the file with
the stage never run). The stage then contributes no rounds, no accumulator
snapshot and no key stretching, and the chain continues with `p` unchanged.
The conditions, per stage, are exactly:
- `scrypt`: `n` not a power of two ≥ 2, or `r` < 1, or `p` < 1 (all three
  members present; a MISSING member is an error, not a drop);
- `balloon`: `space_cost`, `time_cost` or `parallelism` < 1, and the
  reference's own caps `parallelism` > 256 or `space_cost` > 1 000 000;
- a parameter of the wrong JSON type (a string where an integer is expected)
  for scrypt or balloon.
`argon2`, `hkdf`, `pbkdf2` and `randomx` are NEVER dropped: their failures
are library errors and the reference fails closed. Environmental failures (a
missing library) are never a drop. A third-party reader MAY refuse instead of
dropping (this is the only fail-open rule in this document); a reader that
drops MUST report it. Pinned by §13.64 (scrypt `n = 0`).

**Step 4: combine.**

```
v == 13 (and v == 10, 8 — Appendix A.4):   K = XOR(acc)            (v < 13 first appends N(p) once more)
v == 9 and v <= 7:                          K = p                   (no accumulator at all)
```

**Step 5: finalise** — the sequential path's finalisation depends on which
stages ran (§5.5).

### 5.4 Key length by algorithm (both paths)

`key_length` is the *target* length: it sizes `N()` on the independent path
and on the sequential path with an XOR accumulator (v8, v10, v13), where every
snapshot is normalised to it and `K` therefore has exactly this length. On
the sequential path **without** an accumulator (v ≤ 7 and v9, `K = p`) the
combined value keeps the length of the last stage that ran, which can be
shorter than the table (HF-7): scrypt and Balloon always yield 32 bytes,
hash-only chains yield the buffer length `L`; argon2, hkdf and pbkdf2 yield
`key_length`; randomx yields `min(hash_len, 32)` bytes (`hash_len` defaults to
`key_length`; every file the tool writes records 32). §5.5 says what each
cipher does with a `K` of that length.

| `encryption.algorithm`                                                                  | key_length |
|-----------------------------------------------------------------------------------------|:----------:|
| `fernet`, `aes-gcm`, `aes-gcm-siv`, `chacha20-poly1305`, `xchacha20-poly1305`, `camellia`, `aes-ocb3`, every PQC hybrid id, cascade files | 32 |
| `aes-siv`, `threefish-512`                                                              | 64 |
| `threefish-1024`                                                                        | 128 |

### 5.5 Final transform of the combined value

Independent path (depends only on the algorithm):

```
fernet:                                     key = urlsafe_b64(K)                         (44 ASCII bytes)
aes-gcm, aes-gcm-siv, aes-ocb3, chacha20-poly1305, xchacha20-poly1305, camellia, PQC hybrids:
                                            key = SHA256(K)
aes-siv:                                    key = SHA512(K)
threefish-512:                              key = HKDF-SHA256(ikm = K, salt = salt, info = b"threefish-512-key-expansion",  len = 64)
threefish-1024:                             key = HKDF-SHA256(ikm = K, salt = salt, info = b"threefish-1024-key-expansion", len = 128)
cascade files:                              key = K                                       (raw; it becomes the cascade master key)
```

Sequential path. `key_stretch` is true when at least one of argon2, balloon,
scrypt or hkdf ran at least one round, or a randomx stage is active (even
with `rounds: 0`), or a dropped stage did not occur in place of them. A `pbkdf2` stage counts **only** when the file
records `derivation_config.kdf_config.kdf_flag_variant: "loud"`. Files with a
pbkdf2 stage and no recorded variant (every file written before the field was
introduced, including the tool's own fixture corpus) were derived according to
the writer's verbosity setting at the time. The reference reader does not
search: it applies the loud variant when it runs with neither quiet nor
progress output selected and the quiet variant otherwise, unless the environment variable
`OPENSSL_ENCRYPT_LEGACY_QUIET_KDF_FALLBACK` (`1` = quiet, `0` = loud) pins
one. A third-party decryptor SHOULD try the quiet variant (`key_stretch`
false) and, if the payload fails to authenticate, the loud variant.

```
if not key_stretch:                          (no KDF stage ran at least one round; hash rounds or not)
    aes-gcm, camellia, chacha20-poly1305:   key = SHA256(K)                                     (32 bytes)
    aes-siv:                                key = SHA512(K)                                     (64 bytes)
    fernet:                                 key = standard_b64( SHA256(K) )                     (44 ASCII bytes, NOT the URL-safe alphabet;
                                                                                                 the text is the Fernet key — §7.1.2, §13.31)
    threefish-512 / threefish-1024:         t   = standard_b64( SHA256(K) )                     (44 ASCII bytes)
                                            key = HKDF-SHA256(ikm = t, salt = salt, info = b"threefish-…-key-expansion", len = 64 / 128)   (§13.32)
    cascade files:                          key = standard_b64( SHA256(K) )                     (the 44 ASCII bytes ARE the cascade master key — §7.2, §13.33)
    PQC hybrids (§9.1):                     key = standard_b64( SHA256(K) )                     (the 44 ASCII bytes ARE the §9.1 `key`; kk = SHA3-256(key) — §13.34)
    xchacha20-poly1305, aes-gcm-siv, aes-ocb3:   UNREACHABLE. No release ever wrote this combination: the writer derives the
                                            same 44-byte text and the cipher constructor rejects it (XChaCha requires 32 bytes,
                                            AES-GCM-SIV / AES-OCB3 require 16/24/32). A decryptor MUST treat it as impossible (below).
else:                                       (at least one KDF ran a round; a pbkdf2 stage counts only in the loud variant)
    fernet:                                 key = urlsafe_b64(K)                                (44 ASCII bytes)
    aes-siv:                                key = K AS-IS, whatever its length: 32 bytes ⇒ AES-SIV with two 128-bit
                                            halves (AES-128-SIV), 64 ⇒ AES-256-SIV (48 ⇒ AES-192 is accepted by the reader
                                            but no production derivation yields it). On v ≤ 9 a scrypt or Balloon last stage
                                            yields 32 (§13.55, §13.56); argon2 yields 64; v8/v10/v13 always 64. This is a
                                            READ rule: a writer MUST NOT emit an aes-siv file whose derivation yields fewer
                                            than 64 bytes (the 1.4.x writer still can with an explicit format_version 9 —
                                            a defect tracked in the issue tracker, not a format).
    threefish-512 / threefish-1024:         key = HKDF-SHA256(ikm = K, salt = salt, info = b"threefish-…-key-expansion", len = 64 / 128)
                                            (K may be 32 bytes on v ≤ 9 — §13.57, §13.58 — the expansion always applies)
    everything else:                        key = K                                             (32 bytes on every reachable file)
```

**Sequential path with an `hkdf` stage [amended 2026-12-20, gitlab#386].**
The reference implementation reads the hkdf stage's `algorithm` member
(default `sha256`) into the variable that holds the cipher name. From an
ACTIVE hkdf stage on (enabled, whatever its `rounds`, also when the stage is
dropped by the recovery of §5.3 - and provided the implementation has HKDF
at all), the cipher tests of the table above are made against that hash
name. For the names a writer emits (`sha224` / `sha256` / `sha384` /
`sha512`) they never match, and the final transform is:

```
key_stretch true  (the usual case: the hkdf stage ran at least one round, or another KDF did):
    every cipher:                           key = K    (as it is: no urlsafe_b64 for fernet, NO Threefish key expansion)
key_stretch false (hkdf active with rounds 0 and no other KDF ran a round):
    every cipher:                           key = standard_b64( SHA256(K) )      (44 ASCII bytes)
```

(The second row needs a derivation in which nothing sets `key_stretch`: on
the 1.4 line a format 7 / 9 derivation then runs its PBKDF2 fallback, which
sets it, so the row applies there only with an XOR accumulator - formats 8,
10, 13.)

This is the defined behaviour of every file written so far and MUST be
reproduced by a reader; it is not corrected, because that would change the
key of existing files. Consequences: on this path a Threefish key is `K`
itself (on format 13 the stages already yield 64 / 128 bytes); Fernet cannot
be written at all with `key_stretch` true (the cipher needs the 44-character
text) and the writer refuses that combination up front (§14.4). The
independent path is not affected: its hkdf component never touches the
cipher name.

Every cipher therefore receives a uniquely determined byte string (A-2):
32 bytes, 64 bytes, 128 bytes, or exactly the 44 ASCII bytes of a Base64 text
in the four rows that say so. The text is never decoded, sliced or hashed
again except where the row says (Threefish HKDF input, PQC `kk`).

**Flag-variant trial rule** (files with a pbkdf2 stage and no
`kdf_flag_variant`): try quiet first (`key_stretch` false), then loud. When
the quiet variant lands on an UNREACHABLE row the variant is impossible for
that file and the reader proceeds to loud without a decryption attempt; the
tool's own v3 fixtures with `xchacha20-poly1305`, `aes-gcm-siv` and
`aes-ocb3` (pbkdf2 100 000) decrypt only under loud for exactly this reason.

### 5.6 Peppers (hardware / remote): marker and mixing only

A file that needs a pepper carries, under `encryption`: `hsm_plugin` (with
`hsm_config.slot`, and since 1.5.0 / 1.4.10 optionally
`hsm_config.pepper_derivation` and one of `hsm_config.device_serial` /
`hsm_config.device_tag`, gitlab#324 / gitlab#355) for
a hardware pepper, and/or `pepper_plugin` + `pepper_name` for a server-held
pepper. Obtaining the bytes (device challenge-response, server unwrap governed
by `pepper_wrap_version`) is out of scope, with one normative exception for the
HMAC-SHA1 challenge-response family (`yubikey_hsm` / `onlykey_hsm`):

```
response   = HMAC-SHA1(device_secret, salt)                      (20 bytes; the salt is the challenge)
hsm_pepper = response                                             pepper_derivation absent or "raw" (legacy)
hsm_pepper = HKDF-SHA256(ikm = response, salt = salt,             pepper_derivation = "hkdf-sha256-v1"
                         info = "openssl_encrypt/hsm/hmac-sha1-challenge-response/pepper/v1", L = 32)
```

A reader MUST refuse any other `pepper_derivation` value and MUST NOT fall back
to `raw` for it. `device_serial` (integer) only selects the device to
challenge; it never enters the derivation, so a fleet device holding the same
secret still decrypts.

`device_tag` does the same without putting the serial into the file. It is an
object with exactly three members:

```
device_tag = { "scheme": "argon2id-v1",
               "salt":   base64(16 random bytes),
               "digest": base64(Argon2id(secret = "openssl_encrypt/hsm/device-tag/v1" || 0x00 || decimal(serial),
                                          salt = salt, t = 3, m = 65536 KiB, p = 1, L = 16)) }
```

`decimal(serial)` is the serial in ASCII decimal digits without sign or leading
zeros. Argon2id is version 0x13 with empty key and associated data; `salt` and
`digest` are standard-alphabet base64 with padding. A reader that enumerates several devices computes the digest for each
serial and challenges the one that matches (constant-time comparison); a device
that exposes no serial never matches. For the challenge-response family a
reader MUST refuse a `device_tag` that is not an object with a `scheme` name
(`[a-z0-9][a-z0-9-]{0,63}`), an `argon2id-v1` tag with other or additional
members or with a `salt` / `digest` that is not exactly 16 bytes, and a file
that carries both `device_serial` and `device_tag`. A tag of another scheme (at
most 8 string members of at most 256 characters) is not an error: the tag only
selects, so such a file names no device for that reader, as does any tag for a
reader that cannot evaluate Argon2id. The digest is not a secret-keeping construction:
a serial has well under 32 bits, so the memory-hard digest only makes recovering
it by enumeration expensive (and impossible to do for many files at once), and
anyone who already knows a serial can confirm it against a file. The 1.5 line
writes `device_tag`, the 1.4 line writes `device_serial`. Vector (tag): serial
`12345678`, salt `000102030405060708090a0b0c0d0e0f` → digest `3d332c39a15ee21f40432b6d8f2503ea`.

Vector (pepper): response `b617318655057264e28bc0b6fb378c8ef146be00`
(RFC 2202 case 1), salt `000102030405060708090a0b0c0d0e0f` →
`1f99a1fa6a7c748ebec300885a8be622da5b1fff0c4d7b52e527d14972fcdf3d`.
What enters the derivation:

```
pepper = hsm_pepper || remote_pepper          (each absent part is empty; result absent if both are)
lengths: FIDO2 32 bytes, YubiKey / OnlyKey 20 bytes (raw) or 32 bytes (hkdf-sha256-v1), PIV 32 bytes; the reader accepts 16..128
v >= 14 (independent only):   LP(pepper) is the third field of the seed (§5.2)
v <  14, independent:         password || pepper replaces the password before the seed hash
sequential:                   password || salt || pepper is the initial hash buffer (§5.3 step 2); the accumulator seed ignores the pepper
```

Known answers with deterministic fake pepper bytes injected at the derivation
layer (no device): §13.48 and `testfiles/format_spec/pepper_kat.json`.

### 5.7 RandomX KDF (library reference)

`RandomX_KDF(input, s, mode, hash_len)` for one round:

```
seed = SHA256( s || uint32_le(0) || b"randomx_kdf_seed" )
h    = RandomX(key = seed, flags: JIT + SECURE, full memory dataset if mode == "fast" else light mode)(input)   (32 bytes)
return h[0:hash_len]                     (h is 32 bytes; hash_len is read from randomx.hash_len, bounded 1..256 by the
                                          reference, and cannot lengthen the output beyond 32)
```

RandomX is the tevador/RandomX v1.1.10 proof-of-work hash; the reference uses
the `openssl-encrypt-randomx` binding (`randomx_native`, vendored RandomX at
commit f9ae3f235183c452962edd2a15384bdc67f7a11e). `height` is stored but has
no effect on the hash. Known-answer: `RandomX(key = b"test key 000")(b"This is a test")`
= `639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f`.

---

## 6. Associated data (AAD) for the bulk cipher

Whether the metadata is bound into the AEAD is decided by one field:

```
aead_binding = metadata.get("aead_binding", false)        (always false for versions 1–3)
if not aead_binding:            aad = none
elif encryption.wrapped_dek:    aad = envelope_aad(metadata)          (§6.2)
else:                           aad = metadata_b64                    (§6.1)
```

AAD is only ever used with AEAD ciphers and with cascade mode. Fernet and
Camellia never receive AAD, even when `aead_binding` is true for the file.
Consistency rule: when `aead_binding` is true, `hashes.encrypted_hash` MUST be
absent; when it is false or absent, `hashes.encrypted_hash` MUST be present
(§10). A reader MUST reject a file that violates it (B-29; the reference
raises before deriving any key).

### 6.1 Standard files: the literal header bytes

`aad = metadata_b64` — the Base64 text of the metadata exactly as it appears in
the file before the first `:` (the `:` itself excluded). For a hidden
container it is `b64(header_bytes)` (§3.4). Never re-serialise the JSON: key
order and spacing in the file are whatever the writer produced, and the tag
only verifies against those bytes.

### 6.2 Envelope files: canonical reduced metadata

```
reduced = deep copy of metadata
delete reduced["derivation_config"]                                      (whole subtree)
delete reduced["encryption"]["wrapped_dek"], ["dek_slots"], ["dek_slots_mac"], ["dek_slot_count"],
       ["cascade_wrap_salt"]                                                 (if present; spec 1.5.0)
aad = JSON(reduced, sort_keys, separators (",", ":"), ensure_ascii)  as UTF-8 bytes
```

Everything else stays authenticated: `format_version`, `mode`, `hashes`,
`aead_binding`, the cipher fields under `encryption`, `streaming`, `xor_mode`,
`encrypted_at`. For streaming envelope files this same value is the
`aad_prefix` of every chunk (§7.3).

---

## 7. Bulk decryption

`key` below is the §5 key (or the unwrapped DEK for envelope files, §8);
`aad` is the §6 value; `payload` is the Base64-decoded payload of a standard
container, or the raw body of a hidden container.

### 7.1 Single-cipher files (`encryption.cascade` absent or false, no `streaming`)

The blob is `nonce || library_ciphertext`, where the library ciphertext ends
with the authentication tag. The nonce length is fixed per algorithm; the
reference reader tries the current length first and then the legacy lengths
listed.

| on-disk `algorithm`   | key bytes | stored nonce (legacy also tried) | primitive | AAD |
|-----------------------|:---------:|:--------------------------------:|-----------|:---:|
| `aes-gcm`             | 32 | 12 (16: only the first 12 bytes are used) | AES-256-GCM, 16-byte tag | yes |
| `aes-gcm-siv`         | 32 | 12 | AES-256-GCM-SIV (RFC 8452), 16-byte tag | yes |
| `aes-siv`             | **64** (32 or 48 on some v ≤ 9 files, §5.5) | 16 on every 1.4.x/1.5.x file (F-4), random and **not used**; a reader that must accept older files tries 0, then 12, then 16 | AES-SIV (RFC 5297) with the 64-byte key; the 16-byte SIV precedes the ciphertext inside the library blob; AAD is passed as a one-element list `[aad]` when AAD is present and as NO component when it is absent (an empty AAD is never written and MUST NOT be encoded as `[b""]`) | yes |
| `chacha20-poly1305`   | 32 | 12 (16 → first 12 used) | IETF ChaCha20-Poly1305, 16-byte tag | yes |
| `xchacha20-poly1305`  | 32 | 24 (legacy 12) | see §7.1.1 | yes |
| `fernet`              | 32 | none | Fernet token, §7.1.2 | never |
| `threefish-512`       | 64 | 32 | Threefish-512-CTR + Poly1305, §7.1.3 | yes |
| `threefish-1024`      | 128 | 64 | Threefish-1024-CTR + Poly1305, §7.1.3 | yes |
| `aes-ocb3` **[1.4.x only]** | 32 | 12 | AES-256-OCB3, 16-byte tag | yes |
| `camellia` **[1.4.x only]** | 32 | 16 (CBC IV) | Camellia-256-CBC + HMAC-SHA256, §7.1.4 | never |

The on-disk `algorithm` value is the identifier in the first column exactly
(these are the tool's enum values; the cascade `cipher_chain` uses the
registry names of §11 instead, e.g. `aes-256-gcm`). PQC hybrid identifiers
(`ml-kem-*-hybrid`, `ml-kem-*-chacha20`, `hqc-*-hybrid`, legacy `kyber*`) are
handled in §9.1. `pq_security_bits` and `encryption_data` have no effect on the
classical ciphers.

#### 7.1.1 XChaCha20-Poly1305

`encryption.xchacha_nonce_format` selects the construction; absent means `1`.

```
format 2 (every file written by 1.4.x and 1.5.x):
    nonce = blob[0:24]
    subkey       = HChaCha20(key, nonce[0:16])
    chacha_nonce = 4 zero bytes || nonce[16:24]                 (12 bytes)
    plaintext    = ChaCha20-Poly1305-decrypt(subkey, chacha_nonce, blob[24:], aad)

format 1 (legacy; `xchacha_nonce_format` absent) — **[corrected in 1.2, named in 1.3]**. Three
constructions share the absent field; which one applies is decided by CONTEXT, never by trial between them:
    1-S  one-shot file (§7.1):    the stored nonce is 24 bytes;  n12 = blob[0:12]  — the FIRST 12 STORED BYTES, used directly,
                                  no HKDF, no HChaCha20;  ciphertext = blob[24:] (bytes 12..23 are ignored).
                                  Every writer that ever omitted the field wrote this (the 1.2-era files of §13.53 and §13.63,
                                  the 1.4.x files of §13.47). Older writers stored 12 bytes: n12 = blob[0:12], ciphertext =
                                  blob[12:]; a reader that must accept both tries the 24-byte layout first, authenticated.
    1-C  cascade layer (§7.2):    the layer's nonce prefix is 24 bytes;  n12 = HKDF-SHA256(ikm = key, salt = nonce[0:16],
                                  info = nonce[16:24], len = 12);  ciphertext = data[24:]   (§13.54, §13.47's cascade fixture)
    1-T  streaming chunk (§7.3):  nonce_size = 12; the derived 12-byte chunk nonce is n12 directly (no stored nonce)
    plaintext = ChaCha20-Poly1305-decrypt(key, n12, ciphertext, aad)
```

The HKDF funnel is therefore never applied to a one-shot file and the direct
truncation is never applied to a cascade layer; a reader MUST NOT fall back
from one to the other. Spec 1.1 described 1-C for one-shot files, which was
wrong; the historical conformance run (HF-4) rediscovered 1-S from the
1.2-era corpus. Format 2 files carry `xchacha_nonce_format: 2` and use
HChaCha20 in every context.

HChaCha20 is the function of draft-irtf-cfrg-xchacha-03 §2.2.

#### 7.1.2 Fernet

Fernet is the only non-AEAD current cipher. The 32-byte §5 key is turned into
the Fernet key `urlsafe_b64(key)` (§5.5); the payload blob is the Fernet
token (itself URL-safe Base64 inside the standard-Base64 container). Decoding
per the Fernet specification, with no time-to-live check:

```
token = urlsafe_base64_decode(blob);  require token[0] == 0x80
signing_key = key[0:16];  encryption_key = key[16:32]
require HMAC-SHA256(signing_key, token[0:len-32]) == token[len-32:]   (constant time)
iv = token[9:25];  ct = token[25:len-32]
plaintext = PKCS7-unpad(AES-128-CBC-decrypt(encryption_key, iv, ct))
```

The 8-byte timestamp at `token[1:9]` is ignored. Fernet files rely on
`hashes.encrypted_hash` (§10) for ciphertext integrity beyond the token HMAC.

#### 7.1.3 Threefish-CTR + Poly1305 (native extension)

Implemented in the optional `threefish_native` extension (Rust). A
reimplementation needs Threefish-512/1024 (Skein 1.3) and Poly1305:

```
block = 64 (Threefish-512) or 128 (Threefish-1024) bytes;  nonce = 32 or 64 bytes;  N = len(nonce)
tweak     = nonce[0:16]
counter_i = nonce[16:N] || uint64_le(i) || zero bytes to one block            **[corrected in 1.3, HF-3]**
            i.e. the 8-byte little-endian block index sits IMMEDIATELY AFTER the nonce tail:
            Threefish-512:  counter_i[0:16] = nonce[16:32], counter_i[16:24] = uint64_le(i), counter_i[24:64] = 0
            Threefish-1024: counter_i[0:48] = nonce[16:64], counter_i[48:56] = uint64_le(i), counter_i[56:128] = 0
            block index i starts at 0 and increments by one per block; the nonce tail is never incremented
keystream_i = Threefish-encrypt(key, tweak, counter_i);  plaintext_i = ct_i XOR keystream_i (last block truncated)

poly_block = nonce || 0xFF || zero bytes to one block
poly_key   = Threefish-encrypt(key, tweak, poly_block)[0:32]
tag = Poly1305(poly_key) over pad16(aad or empty) || pad16(ciphertext) || uint64_le(len(aad)) || uint64_le(len(ciphertext))
require tag == blob[-16:] (constant time);  ciphertext = blob[nonce_len : -16]
```

`pad16(x)` appends zero bytes to a multiple of 16 (the standard Poly1305-AEAD
padding). Threefish is the block cipher of Skein 1.3 (Ferguson et al., 2010),
§3.3: 72 rounds for the 512-bit block, 80 for the 1024-bit block, key
schedule constant C240 = 0x1BD11BDAA9FC1A22, rotation and permutation tables
as published there. Because the Skein document is external, the block
function is pinned here (B-57; produced by the native extension and
reproduced by the clean-room block cipher):

```
Threefish-512-encrypt (key = 64 zero bytes, tweak = 16 zero bytes, block = 64 zero bytes) =
  b1a2bbc6ef6025bc40eb3822161f36e375d1bb0aee3186fbd19e47c5d479947b7bc2f8586e35f0cff7e7f03084b0b7b1f1ab3961a580a3e97eb41ea14a6d7bbe
Threefish-1024-encrypt(key = 128 zero bytes, tweak = 16 zero bytes, block = 128 zero bytes) =
  f05c3d0a3d05b304f785ddc7d1e036015c8aa76e2f217b06c6e1544c0bc1a90df0accb9473c24e0fd54fea68057f43329cb454761d6df5cf7b2e9b3614fbd5a2
  0b2e4760b40603540d82eabc5482c171c832afbe68406bc39500367a592943fa9a5b4a43286ca3c4cf46104b443143d560a4b230488311df4feef7e1dfe8391e
AEAD with key = zero bytes, nonce = zero bytes, plaintext = one zero block, no AAD:
  ciphertext = the block above (keystream block 0 XOR zeros; note that block 0 cannot distinguish the counter
  position — spec 1.1/1.2 placed the counter at offset block-16 and every one-block vector still verified);
  poly_key   = 7f54cf1c204213eac33dbede00b65034bee18b842ef5443a84fbddee4d684984   (512)
             = 8310ee2e3231fd0e8f9e41a35783f783b61dd2f111917856eda9d76e906db3c7   (1024)
  tag        = 1d70d11328ea5a8a2c410895f671d43e (512);  764aa361c1d9e06ce807a123c0ea81b8 (1024)
```

Production ciphertext material for both sizes (nonce, ciphertext, tag,
`poly_key`, counter and keystream blocks 0 and 1) is in §13.19 and §13.20
(one block) and, decisively, in the multi-block vectors §13.51 (five
Threefish-512 blocks) and §13.52 (three Threefish-1024 blocks); §13.32
exercises the 64-byte key derived from a Base64 text.

#### 7.1.4 Camellia **[1.4.x only]**

```
iv = blob[0:16];  tag = blob[-32:];  ct = blob[16:-32]
require len(ct) >= 16 and len(ct) % 16 == 0
mac_key        = HKDF-SHA256(ikm = key, salt = none, info = b"camellia-hmac-key", len = 32)
legacy_mac_key = SHA256(key || b"hmac_key")
require HMAC-SHA256(mac_key, iv || ct) == tag  or  HMAC-SHA256(legacy_mac_key, iv || ct) == tag
plaintext = PKCS7-unpad(Camellia-256-CBC-decrypt(key, iv, ct))
```

No AAD is ever included. 1.5.x refuses these files.

### 7.2 Cascade files (`encryption.cascade == true`)

```
chain      = encryption.cipher_chain                 (registry names, §11; applied in order on encrypt)
hkdf_hash  = encryption.hkdf_hash                    (default "sha256")
master_key = key;   master_salt = base64_decode(encryption.cascade_salt)   (32 bytes)
v          = format_version

derive_layer_keys(master_key, salt):
    prev = empty
    for i, c in enumerate(chain):
        layer_salt = HKDF-hkdf_hash(ikm = salt, salt = none, info = b"cascade:salt:" || ascii(i), len = 32)   if v >= 12
                   = salt                                                                                     if v < 12
        key_i   = HKDF-hkdf_hash(ikm = master_key, salt = layer_salt, info = b"cascade:key:"   || c || prev, len = key_size(c))
        nonce_i = HKDF-hkdf_hash(ikm = master_key, salt = layer_salt, info = b"cascade:nonce:" || c || prev, len = nonce_size(c))
        prev = key_i[0:16]

decrypt:  data = payload
          for i from len(chain)-1 down to 0:
              aad_i = aad  if (v >= 12 or i == 0) else none
              data  = decrypt_single(cipher = chain[i], key = key_i, blob = data, aad = aad_i)   (§7.1; the layer's nonce is the prefix of `data`)
          plaintext = data
```

`c` is the `cipher_chain` entry **exactly as written in the file**, as UTF-8
bytes, before any alias resolution (A-4). Aliases (§11) are resolved only to
select the primitive and its key, nonce and tag sizes; the HKDF `info`
strings always carry the literal on-disk string. The writer stores whatever
name the user typed, so alias chains exist in the wild (the 1.4.x legacy
fixtures use `["aes-gcm", "xchacha20-poly1305"]`; §13.37 uses
`["aesgcm", "chacha20"]`). Both lines derive identically.

Each layer's output carries its own nonce prefix, so the HKDF-derived
`nonce_i` is informational for decryption (the stored prefix is used) — with
one exception: an `aes-256-siv` / `aes-siv` layer has `nonce_size(c) = 0`,
derives no `nonce_i`, and its layer blob is exactly `SIV(16) || ct` with NO
stored nonce (unlike the one-shot §7.1 row, which stores 16 unused bytes).
§13.54 pins this together with the alias rule. Cascade
layers are always AEAD ciphers (no Fernet, no Camellia). `layer_info` and
`total_overhead` are informational and MUST NOT be trusted for parsing.

---

### 7.3 Streaming files (`metadata.streaming.enabled == true`)

Streaming files carry format_version 12 or 14 and a `streaming` object in the
metadata:

```jsonc
"streaming": { "enabled": true, "chunk_size": 1048576, "chunk_count": N,
               "nonce_prefix": "<b64, 16 bytes>",
               "cascade_nonce_scheme": 2 }      // 1.5.x cascade files only, see below
```

The payload (raw bytes after the `:`, or the hidden-container body) is:

```
"OESC" | payload_version u32le (= 1) | chunk[0] … chunk[N-1] | chunk_count u32le | trailer_hmac (32)
chunk  = chunk_index u32le | ciphertext_len u32le | ciphertext (AEAD output incl. 16-byte tag)
```

All framing integers are **little-endian**; the integers inside key-derivation
inputs below are **big-endian**.

```
nonce_prefix   = base64_decode(streaming.nonce_prefix)          (16 bytes; ≥ 8 accepted)
expected_count = streaming.chunk_count;  require trailer chunk_count == expected_count
aad_prefix     = envelope_aad(metadata) for envelope files, else metadata_b64          (§6)
nonce_size     = nonce length of the algorithm (§7.1); for xchacha20-poly1305: 24 if xchacha_nonce_format == 2 else 12;
                 for cascade files (no `algorithm` field): 12 — the chunk nonce only seeds the per-chunk cascade salt

for i in 0 .. expected_count-1:                        (chunk headers MUST be sequential, len ≤ chunk_size + 1024)
    nonce_i = HKDF-SHA256(ikm = nonce_prefix || uint32_be(i), salt = nonce_prefix,
                          info = b"oesc-chunk-nonce:" || uint32_be(i), len = nonce_size)
    aad_i   = aad_prefix || b":" || uint32_be(i) || b":" || uint32_be(expected_count)
    single cipher:  plaintext_i = AEAD-decrypt(key, nonce_i, ciphertext_i, aad_i)   (the chunk stores no nonce)
    cascade:        see below
    tag_i = ciphertext_i[-16:]

hmac_key = HKDF-SHA256(ikm = key, salt = none, info = b"openssl_encrypt-streaming-hmac-key", len = 32)   (v ≥ 12)
         = SHA256(key || b"oesc-trailer-hmac")                                                        (v < 12, never written)
require HMAC-SHA256(hmac_key, tag_0 || tag_1 || … || tag_{N-1}) == trailer_hmac   (constant time)
plaintext = plaintext_0 || … || plaintext_{N-1}
```

**AES-SIV chunks (A-3).** For `aes-siv` the writer derives `nonce_i` (16
bytes) and then discards it: it is neither stored nor passed to the cipher.
The chunk ciphertext is the RFC 5297 output `SIV(16) || ct` and the S2V input
vector is the one-element list `[aad_i]`, exactly as in §7.1. Streaming
AES-SIV files are written by 1.4.x (§13.38).

Chunk ciphertexts MUST be authenticated individually before use, and the
trailer HMAC MUST verify before any plaintext is released to the caller (the
reference writes to a temporary file and renames only after the trailer
check). Streaming supports only AEAD algorithms.

**Cascade over streaming.** Each chunk is one cascade ciphertext (§7.2) under
`master_key = key`. The cascade salt differs per line, and files written by
one line are **not** readable by the other:

| Writer | `streaming.cascade_nonce_scheme` | cascade salt for chunk i |
|--------|----------------------------------|--------------------------|
| 1.4.x  | absent                           | `cascade_salt \|\| nonce_i` (the HKDF chunk nonce appended to the file's `cascade_salt`; §13.39, three chunks) |
| 1.5.x, scheme 2 (all current 1.5.x writes) | `2` | `HKDF-SHA256(ikm = cascade_salt \|\| uint32_be(i), salt = cascade_salt, info = b"oesc-cascade-chunk-salt:" \|\| uint32_be(i), len = 32)` |
| 1.5.x, scheme 1 (early 1.5.x) | absent | `cascade_salt` for every chunk (per-layer nonce reuse; read-only compatibility) |

A decryptor that must handle both lines can distinguish them only by the
`cascade_nonce_scheme` field (present ⇒ 1.5.x scheme 2) and otherwise by
trial: try the 1.4.x rule first, then scheme 1.

---

## 8. Envelope files (DEK/KEK) and recovery slots

An envelope file encrypts the payload under a random 32-byte **data
encryption key (DEK)**; the password-derived key of §5 acts as the **key
encryption key (KEK)** that unwraps the DEK. Detection: `encryption.wrapped_dek`
is present and non-empty. Nothing about the format version gates this; the
fields are purely additive under `encryption`:

| Field                       | Type     | Meaning                                                |
|-----------------------------|----------|--------------------------------------------------------|
| `encryption.wrapped_dek`    | b64      | AES-256-GCM wrap of the DEK (plain) or a cascade ciphertext (cascade bulk) |
| `encryption.dek_slot_count` | int      | number of recovery slots, bound into the wrap AAD (absent on early files) |
| `encryption.dek_slots`      | JSON list| recovery slots (may be empty)                          |
| `encryption.dek_slots_mac`  | b64      | HMAC-SHA256 over the canonical slot list, keyed from the DEK |
| `encryption.cascade_wrap_salt` | b64   | 32-byte per-wrap master salt of a cascade DEK wrap (spec 1.5.0, gitlab#319); absent on files written before it ⇒ the fixed legacy salt of §8.1 |

### 8.1 Password path (normative)

```
KEK      = §5 key derived from the password with derivation_config (unchanged)
wrap_key = HKDF-SHA256(ikm = KEK, salt = none, info = b"openssl_encrypt.envelope.dek-wrap.v1", len = 32)
wrap_aad = none                                   if dek_slot_count is absent
         = b"openssl_encrypt.envelope.wrapped-dek.slot-count.v1" || b"|" || ascii(dek_slot_count)

plain bulk cipher:
    wrapped = base64_decode(wrapped_dek)          = nonce(12) || ct || tag(16)
    DEK     = AES-256-GCM-decrypt(wrap_key, nonce, ct || tag, wrap_aad)

cascade bulk cipher (encryption.cascade == true):
    master_salt = base64_decode(encryption.cascade_wrap_salt)  if the field is present
                      (MUST decode to exactly 32 bytes, else REJECT the file — never fall back to the fixed salt)
                = b"oesc.envelope.cascade-wrap.salt1" (32 bytes)   if the field is absent (legacy, pre-1.5.0 writers)
    DEK = CascadeDecrypt(ciphertext = base64_decode(wrapped_dek), master_key = wrap_key,
                         master_salt = master_salt,
                         cipher_chain = encryption.cipher_chain, hkdf_hash = encryption.hkdf_hash,
                         format_version = 12 (fixed, regardless of the file's version),
                         xchacha_nonce_format = encryption.xchacha_nonce_format (default 1),
                         aad = wrap_aad)                                        (§7.2)
```

The DEK is then used **directly and unchanged** as the bulk key (it is 32
bytes; the cipher's key-length rule of §5.5 is not applied). For cascade files
it is the cascade master key. The writer accepts envelope mode for `aes-gcm`,
`aes-gcm-siv`, `chacha20-poly1305`, `xchacha20-poly1305`, `aes-siv` (the
32-byte DEK is the AES-SIV key, i.e. two 128-bit halves — §13.42) and cascade;
it refuses `fernet`, `threefish-512` and `threefish-1024`, so an envelope
file naming one of those MUST be rejected (B-40).

**Slot-set integrity (mandatory, fail-closed, checked right after the DEK is
recovered):**

```
mac_key = HKDF-SHA256(ikm = DEK, salt = none, info = b"openssl_encrypt.envelope.slot-set-mac.v1", len = 32)
canon   = JSON(dek_slots, sort_keys, separators (",", ":"), ensure_ascii)   as UTF-8
expected = HMAC-SHA256(mac_key, canon)

if dek_slot_count present:  require len(dek_slots) == dek_slot_count
                            if dek_slot_count > 0: require dek_slots_mac == expected (constant time)
                            if dek_slot_count == 0: dek_slots_mac is not verified — the writer emits none (§13.43);
                                                    a reader MUST NOT require one and MUST ignore one if present (A-6)
else (legacy):              if dek_slots non-empty: require dek_slots_mac == expected
```

**Associated data for the bulk cipher** of an envelope file is *not*
`metadata_b64` but the canonical reduced metadata (§6.2).

### 8.2 Recovery slots (optional for a prototype)

Each slot unwraps the same DEK under a different credential. Every slot is
`{"id": str, "type": str, "wrap": b64, "params": {...}}`. `wrap` is unwrapped
exactly like the primary wrap of §8.1 with the slot KEK in place of the
password KEK — including the HKDF step — but with **no associated data**:

```
slot_wrap_key = HKDF-SHA256(ikm = slot_KEK, salt = none, info = b"openssl_encrypt.envelope.dek-wrap.v1", len = 32)
w = base64_decode(slot.wrap);   DEK = AES-256-GCM-decrypt(slot_wrap_key, w[0:12], w[12:], aad = none)
then verify the slot-set MAC of §8.1 with the recovered DEK
```

Only the slot KEK differs by type:

| type            | params                                              | slot KEK |
|-----------------|-----------------------------------------------------|----------|
| `recovery_code` | `salt` (b64, 16 B)                                  | `HKDF-SHA256(ikm = raw_code, salt, info = b"openssl_encrypt.envelope.recovery-code-kek.v1", 32)`; `raw_code` = Base32-decode of the user's code after upper-casing, dropping non-alphabet characters and re-padding to a multiple of 8 (the code encodes 32 random bytes) |
| `passphrase`    | `salt` (16 B), `argon2: {time_cost, memory_cost, parallelism}` | `Argon2id(secret = passphrase (UTF-8), salt, time_cost, memory_cost (KiB), parallelism, hash_len = 32)`; a reader MUST bound-check the stored parameters (time 1..64, memory 8..2 097 152 KiB, parallelism 1..16) before running Argon2 because the slot MAC cannot be verified yet |
| `pqc`           | `salt` (16 B), `kem_algorithm`, `encapsulated_key` (b64), optional `key_id` | `shared = ML-KEM-decapsulate(kem_algorithm, encapsulated_key, recipient private key)`; `HKDF-SHA256(ikm = shared, salt, info = b"openssl_encrypt.envelope.pqc-recipient-kek.v1", 32)` |
| `shamir`        | `salt` (16 B), `shamir: {threshold, num_shares, key_id?}`; shares are separate files (format below) | `secret` = Shamir reconstruction from ≥ `threshold` share files; `HKDF-SHA256(ikm = secret, salt, info = b"openssl_encrypt.envelope.shamir-secret-kek.v1", 32)`. Written and unlocked by 1.5.x; 1.4.x lists but cannot unlock such a slot. §13.46 |

**Shamir share files (1.5.x).** Each share is a JSON document:

```jsonc
{ "header": "ossl_encrypt_share", "version": 1,
  "metadata": { "threshold": k, "total_shares": n, "share_index": x,      // x is an integer 1..255, unique per share
                "key_id": "<string or null>", "algorithm": "shamir-gf256", "created_at": "<ISO 8601>" },
  "data": [ y_0, y_1, …, y_{L-1} ] }                                        // JSON integers 0..255, one per secret byte (L = 32)
```

Share documents are JSON documents: member names, values and types are
normative; JSON whitespace, indentation, member order and the presence of a
terminal newline are NOT **[added in 1.4.1]**. A reader parses the document
and MUST accept any serialisation of the same object; a conforming writer
MAY emit compact or pretty-printed JSON. The pretty-printed form of the
§14.17 share companions (`wk20_…_share1..3.json`) is fixture-specific, and a
compact serialisation of the same members is equally conforming.

`created_at` **[clarified in 1.4.2]** is informational: the reference stores
it and never consumes it (it is neither an input to the reconstruction nor
compared between shares). A writer MUST emit a valid ISO 8601 timestamp; its
textual representation is NOT canonical — equivalent UTC renderings such as
`2026-09-19T12:00:00+00:00` (the §14.17 companions) and `2026-09-19T12:00:00Z`
are both conforming, and fractional seconds or another valid ISO 8601 offset
form are equally acceptable to a reader, which MUST treat the member as an
opaque informational string. Byte-for-byte equality of Shamir share files
therefore does not depend on the textual rendering of `created_at`.

Reconstruction, per secret byte position `b`, over any `k` shares with
distinct `share_index` (all shares MUST agree on `threshold`, `total_shares`,
`key_id` and `len(data)`): the field is GF(2^8) with the AES polynomial
x^8 + x^4 + x^3 + x + 1 (0x11B), the share's x-coordinate is `share_index`,
and the secret byte is the Lagrange interpolation at x = 0:

```
secret[b] = XOR over shares i of:  y_i[b] · Π_{j ≠ i} ( x_j · inv(x_i XOR x_j) )      (products in GF(2^8))
```

`slot.params.shamir.key_id`, when present, is the share set's `key_id`
(informational binding). The wrap is then unwrapped as for every other slot.

---

## 9. Post-quantum modes

### 9.1 PQC hybrid single-keypair files (symmetric mode)

`encryption.algorithm` is one of the PQC hybrid ids (§11). The payload is
encrypted with a symmetric data cipher under a key derived from a KEM shared
secret; the password protects only the embedded private key.

Fields under `encryption` (top level for v3):

| Field | Meaning |
|-------|---------|
| `pqc_public_key` | b64 raw liboqs public key (always present) |
| `pqc_private_key` | b64; the private key, AES-GCM-wrapped when `pqc_key_encrypted` is true |
| `pqc_key_encrypted` | bool; a decryptor MUST refuse an unwrapped embedded private key unless the caller explicitly opts in |
| `pqc_key_salt` | b64, 16 bytes; MUST be present when `pqc_key_encrypted` is true but is **not used** by the derivation (historical quirk) |
| `pqc_sig_hkdf_salt` | b64, 32 bytes; only for MAYO/CROSS signature keys, unused for KEM decryption |
| `encryption_data` | data cipher id: `aes-gcm` (default), `aes-gcm-siv`, `aes-siv` (step 7: S2V over the stored nonce), `chacha20-poly1305`, `xchacha20-poly1305` (step 7: the 12 stored bytes used DIRECTLY by IETF ChaCha20-Poly1305 — no HChaCha20, no `xchacha_nonce_format`), `aes-ocb3` [1.4.x only]; `threefish-512` / `threefish-1024` **[corrected in 1.4]**: on a file written by 1.5.x the construction of step 7 below (own 32 / 64-byte nonce, second HKDF); on a file written by 1.4.x the label is a defect — the bytes are AES-GCM with a 12-byte nonce (§14.10, W-24) and 1.5.x rejects such a file. Any other id (fernet, camellia, …) on a 1.4.x-written file likewise means AES-GCM bytes; 1.5.x refuses to write or read them |
| `pqc_keystore_key_id` | keystore lookup alternative (out of scope) |

```
1. key      = §5 key for encryption.algorithm (key_length 32)
2. wrapped  = base64_decode(pqc_private_key);  kk = SHA3-256(key)
   private  = AES-256-GCM-decrypt(kk, wrapped[0:12], wrapped[12:], aad = none)
              (if that fails, retry with nonce = wrapped[0:12] and ciphertext = wrapped[16:] — 16-byte-nonce files)
3. kem      = liboqs mechanism for the algorithm id: ml-kem-512-* → ML-KEM-512, ml-kem-768-* → ML-KEM-768,
              ml-kem-1024-* → ML-KEM-1024, hqc-*-hybrid → HQC-128/192/256, kyber*-hybrid → the ML-KEM of the same size
4. payload  = payload_decode(payload text)                                   (§3.3: the lenient standard-container payload decoder)
   ct_len   = KEM ciphertext length of the mechanism (fixed per algorithm, no length prefix on disk)
   encaps   = payload[0:ct_len];  nonce = payload[ct_len : ct_len+12];  ct = payload[ct_len+12:]      (nonce is 12 bytes for every data cipher
             EXCEPT the 1.5.x Threefish forms: encryption_data threefish-512 → nonce = payload[ct_len : ct_len+32], threefish-1024 → 64 bytes,
             ct = the rest; there is NO 12-byte nonce on those files)                                        **[corrected in 1.4]**
5. ss       = KEM-decapsulate(kem, private, encaps)
6. v >= 14:      dk = HKDF-SHA256(ikm = ss, salt = none, len = 32,
                                  info = b"openssl_encrypt.kem.v14|" || kem_name || b"|" || encryption_data || b"|ct=" || SHA256(encaps))
   12 <= v < 14: dk = HKDF-SHA256(ikm = ss, salt = none, len = 32, info = b"openssl_encrypt-kem-key-" || kem_name)
                 if the AEAD tag then fails: retry once with dk = SHA256(ss)          (files written before 1.4.8)
   v < 12:       dk = SHA256(ss)
   (kem_name is the liboqs string, e.g. "ML-KEM-768"; encryption_data the id string, e.g. "aes-gcm"; the SHA-256 digest is raw bytes)
7. plaintext = AEAD(encryption_data)-decrypt(dk, nonce, ct, aad)           aad per §6 (metadata_b64 when aead_binding)
   aes-gcm / aes-gcm-siv / chacha20-poly1305 / aes-ocb3:  the standard AEAD with the 12-byte nonce
   xchacha20-poly1305:   plaintext = ChaCha20-Poly1305-decrypt(dk, nonce, ct, aad) — the 12 stored bytes are the IETF nonce, no HChaCha20
                         (this is the "nonce-format-1 construction" of earlier spec versions, now stated exactly; §13.x vector wk23)   **[corrected in 1.4]**
   aes-siv:              plaintext = AES-SIV(dk).decrypt(ct, [nonce, aad])  — the 12 stored bytes are the FIRST S2V component and the
                         AAD the second (component list [nonce] when there is no AAD); nothing is passed as an IV (wk22)   **[corrected in 1.4]**
   threefish-512 / -1024 (1.5.x-written files only):
                         tf_key = HKDF-SHA256(ikm = dk, salt = none, info = encryption_data || b"-pqc-key-expansion", len = 64 / 128)
                         plaintext = Threefish-AEAD-decrypt(tf_key, blob = nonce(32 / 64) || ct, aad) per §7.1.3   (wk24; 1.4.x cannot read it)
```

**HQC hybrids [corrected in 1.4].** `hqc-128-hybrid` / `hqc-192-hybrid` /
`hqc-256-hybrid` use the construction above with HQC-128/192/256, but only
the fv-5 and fv-6 metadata schemas list the ids: the reference reader of
both lines rejects an HQC file at fv ≥ 7 at the schema, while the writers
still emit them at fv 14 (W-25, gitlab#313). A reader following this
document MAY accept them at any version; the reference does not, and a
writer MUST NOT emit them (§14.10).

The legacy simulation payload forms (`PQC_TEST_DATA:`, `TESTDATA` markers)
are not real ciphertexts; they decrypt only with an explicit opt-in on 1.4.x
and not at all on 1.5.x.

### 9.2 Recipient mode (`mode: "asymmetric"`, format_version 7)

The sender chose a random 32-byte bulk password and wrapped it for each
recipient with ML-KEM.

```jsonc
"asymmetric": {
  "recipients": [ { "key_id": "<fingerprint>", "kem_algorithm": "ML-KEM-768",
                    "encapsulated_key": "<b64>", "encrypted_password": "<b64 nonce12||ct||tag16>",
                    "wrap_version": 3 } ],          // wrap_version absent on files before the v3 wrap
  "sender": { "key_id": "<fingerprint>", "sig_algorithm": "ML-DSA-65" }
},
"derivation_config": { … },                         // §5 shape
"hashes": { "encrypted_hash": "<hex>" },            // releases 1.4.0–1.4.8 also wrote original_hash here (§10)
"signature": { "algorithm": "ML-DSA-65", "value": "<b64>" }
```

```
1. entry = the recipient whose key_id equals the decryptor's own fingerprint (exact string match)
2. signature (mandatory unless the caller opts out):
     canon = JSON(metadata without the top-level "signature" key, sort_keys, separators (",", ":"), ensure_ascii = false) as UTF-8
     require Dilithium3-verify(sender public key, canon, base64_decode(signature.value))
     — the on-disk names `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87` (in `signature.algorithm` and `sender.sig_algorithm`) denote the
       liboqs algorithms `Dilithium2` / `Dilithium3` / `Dilithium5`, i.e. CRYSTALS-Dilithium round 3 — NOT FIPS 204 ML-DSA, whose
       signatures are not interchangeable. The KEM names are genuine FIPS 203 ML-KEM. Pinned by §13.45 (**[corrected in 1.2]**).
     — wire sizes **[pinned in 1.4.2]**: `ML-DSA-65` = CRYSTALS-Dilithium round 3 `Dilithium3`, public key length = 1952 bytes,
       signature length = 3293 bytes (the sizes of `sender_sig_public.bin` and of `signature.value` in §13.45 and the §14.17
       recipient vectors). A 3309-byte FIPS 204 ML-DSA-65 signature is NOT this format's signature primitive and MUST NOT be
       substituted; a reader MUST reject it (the 3293-byte length is a necessary, not sufficient, check). For completeness the
       round-3 sizes of the two other names are `ML-DSA-44` = `Dilithium2` (public key 1312, signature 2420) and `ML-DSA-87` =
       `Dilithium5` (public key 2592, signature 4595); FIPS 204 ML-DSA-44 / -87 signatures (2420 / 4627 bytes) are likewise
       not interchangeable even where a length coincides (ML-DSA-44), because the two generations are different algorithms.
     — `signature.algorithm` is the one member the signature does not cover. A reader that knows which algorithm the sender's
       identity key belongs to MUST verify with that algorithm and reject a file that names another one (names compared after
       mapping the legacy `Dilithium2/3/5` spellings; letter case and surrounding white space of the IDENTITY's stored value are
       not significant) **[added in 1.5.1]**.
2a. payload digest **[added in 1.5.1, gitlab#413]** — MUST whenever the signature of step 2 is verified, and done by the
    reference before step 3 also when the caller opted out of verification:
     payload = payload_decode(payload text)                                                  (§3.3; for a hidden container, its raw body)
     require lowercase_hex(SHA256(payload)) == hashes.encrypted_hash                          (constant-time; 64 hex digits, letter case
                                                                                               of the recorded value not significant)
     — the bulk AEAD of step 5 carries no associated data and its key derives from a password every recipient unwraps, so this
       comparison is what binds the content to the signature: without it any recipient can replace the payload and leave the
       signature valid.
     — `hashes.encrypted_hash` absent or not 64 hex digits while the signature is verified: the reader MUST NOT present the
       content as signed. The 1.5 line of the reference refuses the file. The 1.4 line decrypts it and warns, except when the
       signed metadata carries `original_hash`, which step 5 compares before any plaintext is released. No release wrote a
       recipient-mode file without `encrypted_hash`.
3. ss = ML-KEM-decapsulate(entry.kem_algorithm, own private key, base64_decode(entry.encapsulated_key))
   ep = base64_decode(entry.encrypted_password);  nonce = ep[0:12];  ct = ep[12:]
   if wrap_version present:  require wrap_version == 3 (integer), then
        wk = HKDF-SHA256(ikm = ss, salt = none, len = 32,
                         info = b"openssl_encrypt.password_wrap.v3|" || kem_algorithm || b"|ct=" || SHA256(base64_decode(entry.encapsulated_key)))
        (the digest covers the RAW KEM ciphertext bytes, not the Base64 text — B-55, §13.45)
   else (older files): try wk = HKDF-SHA256(ikm = ss, salt = none, len = 32, info = b"openssl_encrypt.password_wrap.v2")
                       and on failure wk = SHA256(b"openssl_encrypt.password_wrap.v1" || ss)
   bulk_password = AES-256-GCM-decrypt(wk, nonce, ct, aad = none)
4. dk = SEQUENTIAL derivation (§5.3) of bulk_password with the file's derivation_config at the file's format_version (7:
        no XOR accumulator, K = chain output), key_length 32, finalised as for algorithm "fernet" (§5.5): with a KDF stage
        dk = urlsafe_b64(K) (44 ASCII bytes), without one dk = standard_b64(SHA256(K)). The PBKDF2 flag-variant rule applies.
5. plaintext = AES-256-GCM-decrypt(key = dk[0:32], payload[0:12], payload[12:], aad = none)        (payload as decoded in step 2a)
   (the AES key is the first 32 bytes of the Base64 TEXT, a historical quirk that is normative)
   if hashes.original_hash is present (files of releases 1.4.0–1.4.8): require lowercase_hex(SHA256(plaintext)) == it
   before any plaintext is released (§10)
```

**`key_id` = identity fingerprint (normative) [corrected in 1.4.3].** Spec 1.4
– 1.4.2 described `key_id` as an opaque identifier of the identity layer,
which a clean-room writer read as "any stable string" and emitted
placeholders; the production readers then failed at recipient lookup while
the ML-KEM / wrap-v3 / payload construction of the same file was correct.
The rule is:

1. `asymmetric.recipients[].key_id` MUST equal the **identity fingerprint**
   of the recipient identity, computed from that identity's public keys as
   defined below; it is not a caller-chosen label.
2. The reader selects its recipient entry by an **exact string comparison**
   of `key_id` with its own identity's fingerprint (no normalisation, no
   prefix match).
3. `asymmetric.sender.key_id` MUST likewise equal the sender identity's
   fingerprint; a reader that was not given the sender's public key
   explicitly resolves the sender by looking this string up in its identity
   store (exact match) to obtain the signing public key for step 2.
4. The fingerprint is a function of the identity's two public keys and two
   algorithm names (v2, the form every identity created since the v2
   introduction carries and every current writer emits):

```
LP(b)       = uint32_be(len(b)) || b
material    = b"openssl_encrypt-identity-fingerprint-v2\x00"          (domain tag; the trailing byte is NUL)
              || LP(UTF-8(kem_algorithm))                                (e.g. b"ML-KEM-768")
              || LP(kem_public_key)                                      (raw liboqs public key, 1184 bytes for ML-KEM-768)
              || LP(UTF-8(sig_algorithm))                                (the ON-DISK name, e.g. b"ML-DSA-65" — not "Dilithium3")
              || LP(sig_public_key)                                      (raw round-3 Dilithium public key, 1952 bytes for ML-DSA-65)
fingerprint = SHA256(material) rendered as 32 lowercase hex byte pairs joined by ":"     (95 characters, e.g. "72:1d:1a:…:9f:f2")
```

   Both keys of the identity enter the fingerprint, so a recipient's
   fingerprint depends on its signing key as well as on its KEM key, and a
   writer that generates an identity from raw keys MUST hold both public
   keys to compute it. Verified against the reference: `identity create`
   stores exactly this value, `identity import` recomputes it from the
   document's keys and refuses a mismatch, the writer copies
   `recipient.fingerprint` / `sender.fingerprint` into `key_id`, and the
   reader compares `key_id == own fingerprint`.
5. Legacy v1 fingerprints (`SHA256(kem_public_key || sig_public_key)`,
   same rendering) exist on identities created before v2; the reference
   store accepts an identity whose stored fingerprint matches either form,
   and files written for such an identity carry the v1 string. A current
   writer MUST emit the v2 form for identities it creates and MUST copy an
   existing identity's stored fingerprint unchanged; a reader compares
   strings and never recomputes.

The fingerprint hash is SHA-256 in every identity the tool has written; the
`SHA512` / `BLAKE2b` variants of the reference helper are not used for
identities and MUST NOT be emitted.

---

## 10. After decryption: hashes and plaintext

`hashes` is a JSON object with two optional SHA-256 hex digests. Neither is
required for a correct decryption; the AEAD tag (or the Fernet HMAC) is the
integrity mechanism. The one exception is recipient mode (§9.2): there the
signature covers the metadata only, and `encrypted_hash` inside the signed
metadata is what ties the payload to it **[corrected in 1.5.1]**.

| Field            | When present                          | Reader behaviour |
|------------------|---------------------------------------|------------------|
| `original_hash`  | symmetric files written before 2026-08; recipient-mode files written by releases 1.4.0–1.4.8, inside the signed metadata (release 1.4.9 stopped) **[corrected in 1.5.1: 1.1–1.5.0 said "never on asymmetric files"]** | if present, `SHA256(plaintext)` hex MUST equal it (the reference compares in constant time, except on the streaming path). If absent, no check. Writers stopped emitting it because it is an unkeyed plaintext-confirmation oracle. |
| `encrypted_hash` | only when `aead_binding` is false/absent (Fernet, Camellia, pre-binding files, recipient mode) | presence is validated against `aead_binding` (§6). When present, the reference computes `SHA256` (hex) of the DECODED payload blob — the bytes `payload_decode()` returns (§3.3), i.e. the nonce/token/ciphertext bytes, never the Base64 text and never any tolerated whitespace — and rejects the file on a mismatch (constant-time compare) **[corrected in 1.3.2: spec 1.1–1.3.1 said the reference does not compare it]**. A decryptor SHOULD do the same; for a recipient-mode file whose signature it verifies it MUST, before unwrapping the bulk password (§9.2 step 2a) **[corrected in 1.5.1: the statement above held for the symmetric reader only — the recipient-mode reader of the reference did not compare the field before 1.4.10 / 1.5.0]**. |

The plaintext is written verbatim. There is no compression layer and no
archive container in the format: a directory encrypted by the tool is
archived by the CLI before encryption and the archive format is outside this
specification (the decryptor returns the archive bytes).

---

## 11. Identifier registry (as written on disk)

**Single-cipher `encryption.algorithm`:** `fernet`, `aes-gcm`, `aes-gcm-siv`,
`aes-siv`, `chacha20-poly1305`, `xchacha20-poly1305`, `threefish-512`,
`threefish-1024`, `aes-ocb3` [1.4.x only], `camellia` [1.4.x only]; PQC hybrids
`ml-kem-512-hybrid`, `ml-kem-768-hybrid`, `ml-kem-1024-hybrid`,
`ml-kem-512-chacha20`, `ml-kem-768-chacha20`, `ml-kem-1024-chacha20`,
`hqc-128-hybrid`, `hqc-192-hybrid`, `hqc-256-hybrid` (readable by the
reference at fv 5–6 only — its schemas of fv ≥ 7 omit them, §9.1; the
writers still emit them at fv 14, W-25); legacy
`kyber512-hybrid`, `kyber768-hybrid`, `kyber1024-hybrid` (read as the ML-KEM
equivalents on both lines; 1.5.x refuses to write them). **Historical, fv 5–6 only:** the signature-key
hybrids `mayo-1-hybrid`, `mayo-3-hybrid`, `mayo-5-hybrid`, `cross-128-hybrid`,
`cross-192-hybrid`, `cross-256-hybrid` (Appendix A.9); the metadata schemas of
fv ≥ 7 reject them, so a reader MUST reject them at fv ≥ 7 and a current
writer MUST NOT emit them.

**Cascade `cipher_chain` entries (registry names):** `aes-256-gcm`
(aliases `aes-gcm`, `aes256-gcm`, `aesgcm`), `aes-256-gcm-siv` (`aes-gcm-siv`,
`aesgcmsiv`), `aes-256-siv` (`aes-siv`, `aessiv`), `chacha20-poly1305`
(`chacha20`, `chacha20poly1305`), `xchacha20-poly1305` (`xchacha20`,
`xchacha20poly1305`), `threefish-512` (`tf512`, `threefish512`),
`threefish-1024` (`tf1024`, `threefish1024`). Key/nonce/tag sizes as in §7.1.
A reader MUST accept the aliases when selecting the primitive and MUST use the
literal entry in the cascade HKDF info strings (§7.2, A-4).

**KEMs (liboqs names used for decapsulation):** `ML-KEM-512`, `ML-KEM-768`,
`ML-KEM-1024`, `HQC-128`, `HQC-192`, `HQC-256`. Recipient mode uses
`ML-KEM-768` and signs metadata under the name `ML-DSA-65`, which is liboqs
`Dilithium3` (§9.2).

**Hash stages:** §5.1. **KDFs:** §5.1. **`hkdf_hash` (cascade)
[corrected in 1.4]:** the reference reader of both lines accepts exactly
`sha256`, `sha384`, `sha512`, `sha3-256`, `blake2b` (the fv-12–14 schema
enum). The writers of both lines also accept `sha3-384`, `sha3-512` and
`blake2s` and derive with those hashes (§7.2), but the resulting file fails
schema validation on read (W-15): a reader following this document MAY
accept the three extra names with the obvious hash; a writer MUST NOT emit
them (§14.6).

---

## 12. Format-version history and line differences

| Version | Introduced | What a decryptor must do differently |
|:-------:|------------|--------------------------------------|
| 14 | 1.4.8 (default since) | independent-XOR only; TLV seed; PQC key derivation binds the KEM ciphertext (§9); `xor_mode` present |
| 13 | 1.4.x | `xor_mode` chooses independent (per-component salts) or sequential (fixed last-stage cancellation) |
| 12 | 1.4.x | streaming payload (`OESC`); independent-XOR with shared component salt; cascade per-layer salts and AAD on all layers |
| 11 | 1.4.0b10 | first independent-XOR (shared salt); non-streaming |
| 10 | 1.4.x | sequential with XOR accumulator and the last-stage cancellation |
| 9 | 1.4.0b8 | plain sequential chain (no XOR); secure chained round salts |
| 8 | 1.4.0-alpha | cascade introduced; sequential XOR like v10 |
| 7 | 1.3.4 | first version with chained round salts; asymmetric (recipient) mode |
| 6 | pre-1.4.0 | HSM pepper fields |
| 5 | 0.8.1 | `encryption.encryption_data` |
| 4 | 0.7.2 | nested `derivation_config` / `hashes` / `encryption` |
| 3 | ≤ 0.7.0 | flat metadata |

Versions 0–2 never existed on disk. The reference reader accepts 1 ≤
format_version ≤ 14; there is no lower floor check beyond the parsers.

**What 1.5.x no longer reads** (decrypt with 1.4.x and re-encrypt):
Camellia; AES-OCB3 in single-cipher and cascade files (streaming AES-OCB3
files still decrypt); Whirlpool hash rounds (no implementation left, no
SHA-512 substitution); any sequential-path file (v8–v10, v13 sequential)
with `pbkdf2` rounds > 0 (independent-path files that merely record pbkdf2
rounds are fine); the legacy PQC simulation payloads. Kyber-named files still
decrypt (resolved to ML-KEM). 1.5.x additionally writes cascade-over-streaming
files with `cascade_nonce_scheme: 2`, which 1.4.x cannot read (§7.3), and 1.5.x
cannot read 1.4.x cascade-over-streaming files.

**Writer-side line differences [added in 1.4]** (byte-level; the full
list with evidence is `WRITER_SPEC_RESOLUTION.md`): 1.5.x writes PQC hybrid
files with a real Threefish data cipher (§9.1) that 1.4.x cannot read, while
1.4.x mislabels the same request (W-24); 1.4.x writes recipient-mode files
with a `pbkdf2` stage (`kdf_flag_variant: "loud"`) that 1.5.x cannot read,
1.5.x writes them without a KDF (§14.11); 1.5.x never writes `pbkdf2`,
`kdf_flag_variant` or `whirlpool` members and refuses whirlpool rounds; the
`xchacha_nonce_format` member sits before the envelope members on 1.5.x and
after them on 1.4.x (§14.2); 1.5.x may add a top-level `archive` member;
1.5.x's command line hides every new file by default (§14.12). Everything
else a current writer emits is byte-identical on the two lines (§14.17: 22
of the 31 writer vectors were generated on both lines and compared).

---

## 13. Worked vectors

### 13.0 Coverage matrix

Five levels of evidence are distinguished per row: **normatively specified** by this document; **production writer/reader** — the reference implementation implements the path (reads it; writes it unless marked read-only); **clean-room exercised** — `docs/examples/cleanroom_decryptor.py` (imports nothing from the package) decrypted it; **production golden ciphertext** — a fixture written by a shipped release is committed under the paths §13 cites; **end-to-end independently confirmed** — the clean-room decryptor decrypted that production ciphertext to the expected plaintext (a derivation-only vector or a round-trip of the reference against itself does NOT qualify). Two independent reviews back this matrix: the Python clean-room decryptor and the Go clean-room implementation whose reports are `SPEC_REVIEW_HANDOFF.md`, `CONFORMANCE_*.md` and `HISTORICAL_CONFORMANCE_*.md` (repository root; written from spec 1.1 alone, kept unchanged; maintainer resolution in `SPEC_REVIEW_RESOLUTION.md`). Historical-only and intentionally unsupported paths are kept in their own block.

**Current normative paths (v12–v14, both lines unless marked)**

| Area | Specified | Prod. writer/reader | Clean-room | Prod. ciphertext | End-to-end |
|---|:-:|:-:|:-:|:-:|---|
| v14 independent-XOR (TLV seed, per-component salts) | yes | yes | yes | 13.1, 13.2, corpus | yes |
| v13 sequential-XOR incl. PBKDF2 flag variant | yes | yes | yes | 13.3, 13.4 | yes |
| v13 sequential hash buffer: truncation, unchanged tail, key order (A-1) | yes | yes | yes | 13.28, 13.29 | yes |
| Short buffer (< 32) with keyed stages (HF-5) | yes | yes | yes | 13.49 (fv 9) | yes |
| v13 sequential, no KDF: Base64-text key (fernet, Threefish, cascade, PQC) (A-2) | yes | yes | yes | 13.31–13.34 | yes |
| v13 sequential, no KDF with xchacha / aes-gcm-siv / aes-ocb3 | unreachable, MUST reject | writer fails | rejects | none can exist | n/a |
| PBKDF2 activation by rounds (B-54); boolean form = one round (A.6) | yes | yes | rounds form | 13.4; boolean none | rounds form yes |
| KDF entry `enabled: true, rounds: 0` (sequential; randomx still stretches) | yes | yes | no (unpublished) | none | no |
| Dropped stage (scrypt / Balloon parameter failure) (HF-14) | yes | yes (read; fail-open) | scrypt + balloon conditions | 13.64 (fv 7, RandomX) | yes (RandomX needed) |
| Hash stages sha256, blake3 | yes | yes | yes | 13.2, 13.3 | yes |
| Hash stages sha512, sha3_256, sha3_512, blake2b, shake256 | yes | yes | yes | 13.29, 13.35, 13.40, 13.49 | yes |
| Whirlpool [1.4.x only] | yes | 1.4.x | yes | 13.36 | yes |
| Argon2, scrypt, HKDF, Balloon (rounds ignored, A-9), RandomX, PBKDF2 | yes | yes | yes | 13.2–13.6 | yes |
| Argon2 entry: only time_cost/memory_cost/parallelism/rounds/type read | yes | yes | yes | 13.40 | yes |
| Pepper mixing (hardware / remote) | yes | yes | derivation layer only | none (KAT 13.48) | derivation KAT only |
| Non-ASCII UTF-8 password, no normalisation (A-8) | yes | yes | yes | 13.41 (NFC), 13.50 (NFD) | yes |
| AES-GCM, AES-GCM-SIV, AES-SIV (16-byte stored nonce), ChaCha20-Poly1305, XChaCha format 2, Fernet | yes | yes | yes | 13.1, 13.7–13.9, 13.17, 13.18 | yes |
| Threefish-512 / -1024 derivation and one-block ciphertext | yes | yes | yes | 13.19, 13.20 | yes |
| **Threefish-512 / -1024 multi-block CTR counter (HF-3)** | yes | yes | yes | 13.51, 13.52 | yes |
| Threefish block-cipher known answers | yes | native | yes | §7.1.3 KATs | primitive KAT |
| Cascade (non-streaming), canonical names | yes | yes | yes | 13.10 | yes |
| Cascade with alias names in `cipher_chain` (A-4) | yes | yes | yes | 13.37, 13.54 | yes |
| Streaming, single cipher | yes | yes | yes | 13.11, 13.12 | yes |
| Streaming AES-SIV (derived nonce discarded) (A-3) | yes | yes | yes | 13.38 | yes |
| Cascade over streaming, 1.4.x rule | yes | 1.4.x | yes | 13.39 (three chunks) | yes |
| Cascade over streaming, 1.5.x scheme 2 | yes | 1.5.x | yes | 13.21 | yes |
| Hidden container keyless / keyed | yes | yes | yes | 13.13, 13.14 | yes |
| ASCII armor (header lines: specified, never written) | yes | yes | yes (no headers) | 13.15 | yes |
| Envelope, main-password path incl. slot-set MAC | yes | yes | yes | 13.16 | yes |
| Envelope, `dek_slot_count` 0 without MAC (A-6) | yes | yes | yes | 13.43 | yes |
| Envelope, aes-siv bulk with the 32-byte DEK (B-40) | yes | yes | yes | 13.42 | yes |
| Recovery-slot unlock: passphrase, recovery_code, pqc | yes | yes | yes | 13.22, 13.23, 13.44 | yes |
| Recovery-slot unlock: shamir (1.5.x; share format §8.2) | yes | 1.5.x | yes | 13.46 | yes |
| PQC hybrid single-keypair: v14 transcript, v13 HKDF, v13 retry, sequential path | yes | yes | yes | 13.24–13.26, 13.34 | yes |
| PQC recipient mode, wrap_version 3 (Dilithium3 signature, raw-ciphertext digest) | yes | yes | yes | 13.45 | yes |
| PQC recipient mode, wrap_version 2 / absent | yes | yes | no | `testfiles/asymmetric_wrap/` | no |
| PQC hybrid data ciphers aes-siv (S2V over the nonce), xchacha20-poly1305 (plain 12-byte) [1.4] | yes | yes | yes | §14.17 wk22, wk23 (frozen production ciphertext) | yes |
| PQC hybrid Threefish data cipher, 1.5.x form [1.4] | yes | 1.5.x | yes | §14.17 wk24 | yes |
| Independent-path `scrypt` / `balloon` entry with `rounds: 0` [1.4] | yes | yes | no | none (writer KATs use rounds 10) | no |
| Independent-path `scrypt` / `balloon` / `hkdf` entry with `rounds` > 1 (gitlab#337): reader accepts, writer MUST NOT emit | yes | reader yes; writer refuses since 2026-12-16 (test-only override for the frozen vectors) | n/a | the deterministic §14.17 vectors carry `rounds: 10` (pre-rule) | n/a |
| Independent-path `hkdf` entry with `algorithm` other than `sha256` (gitlab#387): reader ignores the member, writer MUST NOT emit | yes | reader yes; writer refuses since 2026-12-17 | n/a | none | n/a |
| Sequential-path enabled KDF entry with `rounds` < 1 (gitlab#391): reader runs no round and appends the snapshot, writer MUST NOT emit | yes | reader yes; writer refuses since 2026-12-18 | yes (reader) | none | n/a |
| Sequential `hkdf` stage with `rounds` ≥ 2, after a multi-round `scrypt` stage (§5.5 round salts) | yes | yes (writable since 2026-12-18, gitlab#390) | yes | 13.66 | yes |
| 1.5.x sparse `hash_config` / `kdf_config` shape (F-8) | yes | 1.5.x | yes | 13.21 | yes |
| Canonical JSON with non-integer numbers (A-5) | prohibited; MUST reject | never written (schemas fv ≥ 3 declare integers; fv 1–2 are not schema-checked and were never written) | rejects | none exist | n/a |

The writer-side companion of this matrix (what a writer may emit, which
vectors are byte-exact, and whether an independent writer has been
exercised) is §14.18.

**Historical and read-only paths**

| Area | Specified | Prod. writer/reader | Clean-room | Prod. ciphertext | End-to-end |
|---|:-:|:-:|:-:|:-:|---|
| v11, v12 independent (shared component salt) | yes | read | yes | corpus | yes |
| v10 sequential (A.4 cancellation) | yes | read (write needs an override) | yes | 13.30 | yes |
| v9 sequential, `K = p` (no accumulator) | yes | read/write | yes | 13.49, 13.53–13.58, corpus | yes |
| Sequential short `K` (32 bytes) into AES-SIV / Threefish on v ≤ 9 (HF-7) | yes | read/write | yes | 13.55–13.58 | yes |
| v7 chained round salts (A.3) | yes | read/write | yes | 13.64 (RandomX) | yes |
| Pre-v7 round salts incl. the full-digest PBKDF2 salt and the salt-derived keyed-stage material (A.3) | yes | read | yes | 13.61–13.63, 13.65; corpus/v5 fp100 (shake256 × 2), fp110 (blake2b × 2) | yes |
| v3 flat metadata, nested PBKDF2 count (A.1) | yes | read | yes | 13.61, 13.62 | yes |
| XChaCha nonce format 1-S (one-shot, first 12 stored bytes) | yes | read | yes | 13.53, 13.63 (RandomX-free), 13.47 | yes |
| XChaCha nonce format 1-C (cascade layer, HKDF funnel) | yes | read | yes | 13.54 (RandomX-free), `xchacha_legacy/cascade` | yes |
| XChaCha nonce format 1-T (streaming, derived nonce) | yes | read | yes | `xchacha_legacy/streaming` (RandomX) | yes (RandomX needed) |
| AES-OCB3 [1.4.x only] | yes | 1.4.x read | yes | 13.65, `testfiles/v5/` | yes |
| Camellia [1.4.x only] | yes | 1.4.x read | no | none exists | no |
| Cascade over streaming, early-1.5.x scheme 1 | yes | 1.5.x read | no | none (no writer) | no |
| Signature-key hybrids mayo-*/cross-* (fv 5–6) | yes (A.9) | read at fv 5–6 | yes | 13.59, 13.60 | yes |
| Simulation PQC payloads (`TESTDATA`) | described, MUST reject | opt-in only | rejects | `testfiles/v3–v5` | n/a |
| PBKDF2 boolean form | yes | read | no | none (no writer) | no |
| Whirlpool SHA-512 substitution (A.7) | yes | 1.4.x read with env var | no | none | no |

Every file below is committed under `openssl_encrypt/unittests/testfiles/format_spec/` — this section's own vectors (45-byte plaintext `plain.txt`; §13.39 uses the 2160-byte `plain_2chunks.txt`), and under `format_spec/corpus/` line-independent snapshots of the cited fixture-corpus files (57-byte `plaintext.bin`) and recovery-slot files, taken from the 1.4.x tree; the per-line corpora `…/testfiles/format_versions/` and `…/testfiles/recovery_slots/` differ between 1.4.x and 1.5.x and are NOT the files whose values are published here. §13.47 cites `…/testfiles/xchacha_legacy/`, identical on both lines. The historical corpora `…/testfiles/v3`, `v4`, `v5`, `v7`, `v12` (the directory is named after the tool version that produced it — every file inside declares `format_version` 9, HF-16), `xchacha_legacy` and `xchacha_v2` are described file by file in `…/testfiles/CORPUS_MANIFEST.json` (credential, on-disk version, algorithm, whether and under which variant the reference decrypts it, plaintext hash); their credential is `1234`. All were produced by openssl_encrypt 1.4.x (13.21, 13.46 and 13.66 by 1.5.x) and decrypted by an implementation written from this document alone (`openssl_encrypt/docs/examples/cleanroom_decryptor.py`), which also recorded the intermediate values; `scripts/format_spec_section.py` renders a section from a fixture. Every standard-container vector also publishes its literal header (`metadata_b64`), which is the §6.1 AAD and lets the bulk layer be reproduced without the repository. Byte values are hex; `C.*` are the XOR components of §5.2, `acc.*` the accumulator snapshots of §5.3, `K` the combined value and `key` the final cipher key (for Fernet, the 44-byte Base64 text shown as hex).

### 13.1 v14, independent-XOR, AES-256-GCM, sha256×2 + scrypt(64,1,1)
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_aesgcm_min.enc`; password `spec-vector-password`; size 1605 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 14,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "u3QyHTuw28nHKb2ByLfVOA==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 64,
    "r": 1,
    "p": 1,
    "rounds": 10
   }
  }
 },
 "hashes": {},
 "encryption": {
  "algorithm": "aes-gcm",
  "encryption_data": "aes-gcm"
 },
 "aead_binding": true,
 "xor_mode": "independent"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAidTNReUhUdXcyOG5IS2IyQnlMZlZPQT09IiwgImhhc2hfY29uZmlnIjogeyJzaGE1MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhMzg0IjogeyJyb3VuZHMiOiAwfSwgInNoYTI1NiI6IHsicm91bmRzIjogMn0sICJzaGEyMjQiOiB7InJvdW5kcyI6IDB9LCAic2hhM181MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhM18zODQiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yNTYiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yMjQiOiB7InJvdW5kcyI6IDB9LCAiYmxha2UyYiI6IHsicm91bmRzIjogMH0sICJibGFrZTMiOiB7InJvdW5kcyI6IDB9LCAic2hha2UyNTYiOiB7InJvdW5kcyI6IDB9LCAic2hha2UxMjgiOiB7InJvdW5kcyI6IDB9LCAid2hpcmxwb29sIjogeyJyb3VuZHMiOiAwfX0sICJrZGZfY29uZmlnIjogeyJzY3J5cHQiOiB7ImVuYWJsZWQiOiB0cnVlLCAibiI6IDY0LCAiciI6IDEsICJwIjogMSwgInJvdW5kcyI6IDEwfSwgImFyZ29uMiI6IHsiZW5hYmxlZCI6IGZhbHNlLCAidGltZV9jb3N0IjogMywgIm1lbW9yeV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJoYXNoX2xlbiI6IDMyLCAidHlwZSI6IDIsICJyb3VuZHMiOiAwfSwgImJhbGxvb24iOiB7ImVuYWJsZWQiOiBmYWxzZSwgInRpbWVfY29zdCI6IDMsICJzcGFjZV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJyb3VuZHMiOiAwfSwgImhrZGYiOiB7ImVuYWJsZWQiOiBmYWxzZSwgInJvdW5kcyI6IDEsICJhbGdvcml0aG0iOiAic2hhMjU2IiwgImluZm8iOiAib3BlbnNzbF9lbmNyeXB0X2hrZGYifSwgInJhbmRvbXgiOiB7ImVuYWJsZWQiOiBmYWxzZSwgInJvdW5kcyI6IDAsICJtb2RlIjogImxpZ2h0IiwgImhlaWdodCI6IDEsICJoYXNoX2xlbiI6IDMyfX19LCAiaGFzaGVzIjoge30sICJlbmNyeXB0aW9uIjogeyJhbGdvcml0aG0iOiAiYWVzLWdjbSIsICJlbmNyeXB0aW9uX2RhdGEiOiAiYWVzLWdjbSJ9LCAiYWVhZF9iaW5kaW5nIjogdHJ1ZSwgInhvcl9tb2RlIjogImluZGVwZW5kZW50IiwgImVuY3J5cHRlZF9hdCI6ICIyMDI2LTA5LTE4VDA2OjQ2OjEzWiJ9
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `bb74321d3bb0dbc9c729bd81c8b7d538` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f726400000010bb74321d3bb0dbc9c729bd81c8b7d53800000000` |
| `x` | `1c35ce2cb03a861b6b9911a119ef75167a6cff56da475e544ce76dace543538b` |
| `cs.sha256` | `3691f879bdd4db32bbc39e139857c148` |
| `C0` | `1c35ce2cb03a861b6b9911a119ef75167a6cff56da475e544ce76dace543538b` |
| `C.sha256` | `ab81f2bbb96df2af879b9b80c30753af1ad209914fc2d07f11c07c2e2b4105f7` |
| `cs.scrypt` | `e39485f693ba756ab5b578187bb2924d` |
| `C.scrypt` | `23275af310f20efa3c94b2a6274e6aa61ac66eeebf9cf15893e81e7ce4e282ae` |
| `K` | `9493666419a57a4ed0963887fda64c1f7a7898292a197f73cecf0ffe2ae0d4d2` |
| `key` | `6b53a7394eaef2b8ebcb376d923db751a950bd0af3d2209b92092cf64071c190` |
| `aad_len` | `1504` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.2 v14, independent-XOR with sha256, blake3, argon2, scrypt and hkdf components
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_indep_multi.enc`; password `spec-vector-password`; size 1605 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 14,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "wPZMCzI6a8kLHQNku7M10g==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   },
   "blake3": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 64,
    "r": 1,
    "p": 1,
    "rounds": 10
   },
   "argon2": {
    "enabled": true,
    "time_cost": 1,
    "memory_cost": 8192,
    "parallelism": 1,
    "hash_len": 32,
    "type": 2,
    "rounds": 10
   },
   "hkdf": {
    "enabled": true,
    "rounds": 1,
    "algorithm": "sha256",
    "info": "openssl_encrypt_hkdf"
   }
  }
 },
 "hashes": {},
 "encryption": {
  "algorithm": "aes-gcm",
  "encryption_data": "aes-gcm"
 },
 "aead_binding": true,
 "xor_mode": "independent"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAid1BaTUN6STZhOGtMSFFOa3U3TTEwZz09IiwgImhhc2hfY29uZmlnIjogeyJzaGE1MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhMzg0IjogeyJyb3VuZHMiOiAwfSwgInNoYTI1NiI6IHsicm91bmRzIjogMn0sICJzaGEyMjQiOiB7InJvdW5kcyI6IDB9LCAic2hhM181MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhM18zODQiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yNTYiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yMjQiOiB7InJvdW5kcyI6IDB9LCAiYmxha2UyYiI6IHsicm91bmRzIjogMH0sICJibGFrZTMiOiB7InJvdW5kcyI6IDJ9LCAic2hha2UyNTYiOiB7InJvdW5kcyI6IDB9LCAic2hha2UxMjgiOiB7InJvdW5kcyI6IDB9LCAid2hpcmxwb29sIjogeyJyb3VuZHMiOiAwfX0sICJrZGZfY29uZmlnIjogeyJzY3J5cHQiOiB7ImVuYWJsZWQiOiB0cnVlLCAibiI6IDY0LCAiciI6IDEsICJwIjogMSwgInJvdW5kcyI6IDEwfSwgImFyZ29uMiI6IHsiZW5hYmxlZCI6IHRydWUsICJ0aW1lX2Nvc3QiOiAxLCAibWVtb3J5X2Nvc3QiOiA4MTkyLCAicGFyYWxsZWxpc20iOiAxLCAiaGFzaF9sZW4iOiAzMiwgInR5cGUiOiAyLCAicm91bmRzIjogMTB9LCAiYmFsbG9vbiI6IHsiZW5hYmxlZCI6IGZhbHNlLCAidGltZV9jb3N0IjogMywgInNwYWNlX2Nvc3QiOiA2NTUzNiwgInBhcmFsbGVsaXNtIjogNCwgInJvdW5kcyI6IDB9LCAiaGtkZiI6IHsiZW5hYmxlZCI6IHRydWUsICJyb3VuZHMiOiAxLCAiYWxnb3JpdGhtIjogInNoYTI1NiIsICJpbmZvIjogIm9wZW5zc2xfZW5jcnlwdF9oa2RmIn0sICJyYW5kb214IjogeyJlbmFibGVkIjogZmFsc2UsICJyb3VuZHMiOiAwLCAibW9kZSI6ICJsaWdodCIsICJoZWlnaHQiOiAxLCAiaGFzaF9sZW4iOiAzMn19fSwgImhhc2hlcyI6IHt9LCAiZW5jcnlwdGlvbiI6IHsiYWxnb3JpdGhtIjogImFlcy1nY20iLCAiZW5jcnlwdGlvbl9kYXRhIjogImFlcy1nY20ifSwgImFlYWRfYmluZGluZyI6IHRydWUsICJ4b3JfbW9kZSI6ICJpbmRlcGVuZGVudCIsICJlbmNyeXB0ZWRfYXQiOiAiMjAyNi0wOS0xOFQwNjo0NjoxMloifQ==
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `c0f64c0b323a6bc90b1d0364bbb335d2` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f726400000010c0f64c0b323a6bc90b1d0364bbb335d200000000` |
| `x` | `f720349577a28eb8850e0f65ad50470f74aa0bb1a2aa4326e767f81b21b711cd` |
| `cs.sha256` | `7451838ccf418d28ff65e265ffdb0b0e` |
| `C0` | `f720349577a28eb8850e0f65ad50470f74aa0bb1a2aa4326e767f81b21b711cd` |
| `C.sha256` | `4acdbdad51cc9439069abe04dd353652f43021c9e0a0409bf0616642959f25a1` |
| `cs.blake3` | `744f2765ffbd5aeb6011646d89107caf` |
| `C.blake3` | `e47fd2b5978d6a0d5c3ec60eda4a810b7847eabff21c43b983c38013da1f5b71` |
| `cs.scrypt` | `cfeb0c3806ef016415ce37e0e64f9eaa` |
| `C.scrypt` | `d8cd91376c9841533e141621bc87dcd00cdf8964abec2e31ba2478699e402ca1` |
| `cs.argon2` | `3ec17559090b26f4ad47dd0a85091165` |
| `C.argon2` | `b0db9d2a97f418e69110c05484cd503b75b1caccd9a8afedba0c7c336e93f979` |
| `cs.hkdf` | `6abf769fd17bc12ee234bcea8e256341` |
| `C.hkdf` | `4278f301560d8ac190e23c8fefdbf300d6a8bde7206f120b18b579d5d221a804` |
| `K` | `73fca4911c82a3f8e04c9d957dbe8fbd571b3e88e23dd3d38c5863c54cc512c1` |
| `key` | `32bbbc54030826bbd59e8aa5a65d40824b2cd548ed43ba5829bafe34d74ea787` |
| `aad_len` | `1504` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.3 v13, sequential-XOR (`--use-xor-composition`), same stages
File: `openssl_encrypt/unittests/testfiles/format_spec/v13_seq_multi.enc`; password `spec-vector-password`; size 1601 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 13,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "J0uYJ+W2WikjCVHew+/1GQ==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   },
   "blake3": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 64,
    "r": 1,
    "p": 1,
    "rounds": 10
   },
   "argon2": {
    "enabled": true,
    "time_cost": 1,
    "memory_cost": 8192,
    "parallelism": 1,
    "hash_len": 32,
    "type": 2,
    "rounds": 10
   },
   "hkdf": {
    "enabled": true,
    "rounds": 1,
    "algorithm": "sha256",
    "info": "openssl_encrypt_hkdf"
   }
  }
 },
 "hashes": {},
 "encryption": {
  "algorithm": "aes-gcm",
  "encryption_data": "aes-gcm"
 },
 "aead_binding": true,
 "xor_mode": "sequential"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDEzLCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiSjB1WUorVzJXaWtqQ1ZIZXcrLzFHUT09IiwgImhhc2hfY29uZmlnIjogeyJzaGE1MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhMzg0IjogeyJyb3VuZHMiOiAwfSwgInNoYTI1NiI6IHsicm91bmRzIjogMn0sICJzaGEyMjQiOiB7InJvdW5kcyI6IDB9LCAic2hhM181MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhM18zODQiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yNTYiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yMjQiOiB7InJvdW5kcyI6IDB9LCAiYmxha2UyYiI6IHsicm91bmRzIjogMH0sICJibGFrZTMiOiB7InJvdW5kcyI6IDJ9LCAic2hha2UyNTYiOiB7InJvdW5kcyI6IDB9LCAic2hha2UxMjgiOiB7InJvdW5kcyI6IDB9LCAid2hpcmxwb29sIjogeyJyb3VuZHMiOiAwfX0sICJrZGZfY29uZmlnIjogeyJzY3J5cHQiOiB7ImVuYWJsZWQiOiB0cnVlLCAibiI6IDY0LCAiciI6IDEsICJwIjogMSwgInJvdW5kcyI6IDEwfSwgImFyZ29uMiI6IHsiZW5hYmxlZCI6IHRydWUsICJ0aW1lX2Nvc3QiOiAxLCAibWVtb3J5X2Nvc3QiOiA4MTkyLCAicGFyYWxsZWxpc20iOiAxLCAiaGFzaF9sZW4iOiAzMiwgInR5cGUiOiAyLCAicm91bmRzIjogMTB9LCAiYmFsbG9vbiI6IHsiZW5hYmxlZCI6IGZhbHNlLCAidGltZV9jb3N0IjogMywgInNwYWNlX2Nvc3QiOiA2NTUzNiwgInBhcmFsbGVsaXNtIjogNCwgInJvdW5kcyI6IDB9LCAiaGtkZiI6IHsiZW5hYmxlZCI6IHRydWUsICJyb3VuZHMiOiAxLCAiYWxnb3JpdGhtIjogInNoYTI1NiIsICJpbmZvIjogIm9wZW5zc2xfZW5jcnlwdF9oa2RmIn0sICJyYW5kb214IjogeyJlbmFibGVkIjogZmFsc2UsICJyb3VuZHMiOiAwLCAibW9kZSI6ICJsaWdodCIsICJoZWlnaHQiOiAxLCAiaGFzaF9sZW4iOiAzMn19fSwgImhhc2hlcyI6IHt9LCAiZW5jcnlwdGlvbiI6IHsiYWxnb3JpdGhtIjogImFlcy1nY20iLCAiZW5jcnlwdGlvbl9kYXRhIjogImFlcy1nY20ifSwgImFlYWRfYmluZGluZyI6IHRydWUsICJ4b3JfbW9kZSI6ICJzZXF1ZW50aWFsIiwgImVuY3J5cHRlZF9hdCI6ICIyMDI2LTA5LTE4VDA2OjQ2OjEyWiJ9
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `274b9827e5b65a29230951dec3eff519` |
| `acc0` | `84b74940f71085f493f40b066d4b0de2a69f1a608cfb19a334659e4b31893689` |
| `acc.sha256` | `bf8e7a69344909bae0477b6db3c986949d69c2e193219710b5f99d1f2ae16c29` |
| `acc.blake3` | `b2fc84053f12b6ae237d3250c4305b57a1ee2c1537aa6b0b271875b29804ff30` |
| `acc.argon2` | `ddf07d2f56c47c9f567dffa83e2c88a1541d480d48a86057197e8f438eea34f8` |
| `acc.scrypt` | `5ec734490ce1ca3b371f7ca16ed146815016f66cdd90491ae83e0a3490b7c808` |
| `acc.hkdf` | `b75d41c84a626efa7a652f896d283a3198f75aec3cb4d3cb6afa1373426862b3` |
| `K` | `bdafbf82ec0ce2be4bc9eebb2767243006e4101981fc1f3e3d3ee0e2df593bd3` |
| `key` | `bdafbf82ec0ce2be4bc9eebb2767243006e4101981fc1f3e3d3ee0e2df593bd3` |
| `aad_len` | `1500` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.4 v13 sequential with a PBKDF2 stage and Fernet (fixture corpus; quiet flag variant)
File: `openssl_encrypt/unittests/testfiles/format_spec/corpus/format_versions/v13_sequential.enc`; password `fixture-corpus-password-2026`; size 898 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 13,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "uzVhkl2rPhIM434qpms6Lg==",
  "hash_config": {
   "sha256": {
    "rounds": 10
   }
  },
  "kdf_config": {
   "pbkdf2": {
    "rounds": 1000
   }
  }
 },
 "hashes": {
  "original_hash": "eea74adbd2d3bae16de2c35ff48c714c303dd0dcc5095beadb450cd6b8805fa4",
  "encrypted_hash": "576f28b7571abb645b3dd394413f14d6189de5c36fe5a2e34e77ab8be86c923f"
 },
 "encryption": {
  "algorithm": "fernet",
  "encryption_data": "aes-gcm"
 },
 "xor_mode": "sequential"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDEzLCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAidXpWaGtsMnJQaElNNDM0cXBtczZMZz09IiwgImhhc2hfY29uZmlnIjogeyJzaGEyNTYiOiB7InJvdW5kcyI6IDEwfX0sICJrZGZfY29uZmlnIjogeyJwYmtkZjIiOiB7InJvdW5kcyI6IDEwMDB9fX0sICJoYXNoZXMiOiB7Im9yaWdpbmFsX2hhc2giOiAiZWVhNzRhZGJkMmQzYmFlMTZkZTJjMzVmZjQ4YzcxNGMzMDNkZDBkY2M1MDk1YmVhZGI0NTBjZDZiODgwNWZhNCIsICJlbmNyeXB0ZWRfaGFzaCI6ICI1NzZmMjhiNzU3MWFiYjY0NWIzZGQzOTQ0MTNmMTRkNjE4OWRlNWMzNmZlNWEyZTM0ZTc3YWI4YmU4NmM5MjNmIn0sICJlbmNyeXB0aW9uIjogeyJhbGdvcml0aG0iOiAiZmVybmV0IiwgImVuY3J5cHRpb25fZGF0YSI6ICJhZXMtZ2NtIn0sICJ4b3JfbW9kZSI6ICJzZXF1ZW50aWFsIiwgImVuY3J5cHRlZF9hdCI6ICIyMDI2LTA3LTEwVDExOjA5OjI4WiJ9
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `acc0` | `597812ad2cc23e8748bdc8195b97fcb4378c3e1f22afa231d623db2fe4237977` |
| `acc.sha256` | `33abbe552fde2175d60b1ae80ca76ed6b140cbbf9a3a2a31f9669e5b0c237323` |
| `acc.pbkdf2` | `e6fe88217c17c67c49ced2d50e5753d8cddc59dfd8c37af72a5c62e5e67513ed` |
| `pbkdf2_variant_tried` | `quiet` |
| `K` | `8c2d24d97f0bd98ed77800245967c1ba4b10ac7f6056f2f7051927910e7519b9` |
| `aad_len` | `None` |

Plaintext (57 bytes): `b'openssl_encrypt format-version fixture corpus 2026-07-10\n'`; SHA-256 `eea74adbd2d3bae16de2c35ff48c714c303dd0dcc5095beadb450cd6b8805fa4`.

### 13.5 v14 with a Balloon component (space 16, time 1, delta 4 — Appendix B)
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_balloon.enc`; password `spec-vector-password`; size 1605 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 14,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "F6bhpau3W7VRSSSyfkAUyQ==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "balloon": {
    "enabled": true,
    "time_cost": 1,
    "space_cost": 16,
    "parallelism": 1,
    "rounds": 10
   }
  }
 },
 "hashes": {},
 "encryption": {
  "algorithm": "aes-gcm",
  "encryption_data": "aes-gcm"
 },
 "aead_binding": true,
 "xor_mode": "independent"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiRjZiaHBhdTNXN1ZSU1NTeWZrQVV5UT09IiwgImhhc2hfY29uZmlnIjogeyJzaGE1MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhMzg0IjogeyJyb3VuZHMiOiAwfSwgInNoYTI1NiI6IHsicm91bmRzIjogMn0sICJzaGEyMjQiOiB7InJvdW5kcyI6IDB9LCAic2hhM181MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhM18zODQiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yNTYiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yMjQiOiB7InJvdW5kcyI6IDB9LCAiYmxha2UyYiI6IHsicm91bmRzIjogMH0sICJibGFrZTMiOiB7InJvdW5kcyI6IDB9LCAic2hha2UyNTYiOiB7InJvdW5kcyI6IDB9LCAic2hha2UxMjgiOiB7InJvdW5kcyI6IDB9LCAid2hpcmxwb29sIjogeyJyb3VuZHMiOiAwfX0sICJrZGZfY29uZmlnIjogeyJzY3J5cHQiOiB7ImVuYWJsZWQiOiBmYWxzZSwgIm4iOiAxNjM4NCwgInIiOiA4LCAicCI6IDEsICJyb3VuZHMiOiAwfSwgImFyZ29uMiI6IHsiZW5hYmxlZCI6IGZhbHNlLCAidGltZV9jb3N0IjogMywgIm1lbW9yeV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJoYXNoX2xlbiI6IDMyLCAidHlwZSI6IDIsICJyb3VuZHMiOiAwfSwgImJhbGxvb24iOiB7ImVuYWJsZWQiOiB0cnVlLCAidGltZV9jb3N0IjogMSwgInNwYWNlX2Nvc3QiOiAxNiwgInBhcmFsbGVsaXNtIjogMSwgInJvdW5kcyI6IDEwfSwgImhrZGYiOiB7ImVuYWJsZWQiOiBmYWxzZSwgInJvdW5kcyI6IDEsICJhbGdvcml0aG0iOiAic2hhMjU2IiwgImluZm8iOiAib3BlbnNzbF9lbmNyeXB0X2hrZGYifSwgInJhbmRvbXgiOiB7ImVuYWJsZWQiOiBmYWxzZSwgInJvdW5kcyI6IDAsICJtb2RlIjogImxpZ2h0IiwgImhlaWdodCI6IDEsICJoYXNoX2xlbiI6IDMyfX19LCAiaGFzaGVzIjoge30sICJlbmNyeXB0aW9uIjogeyJhbGdvcml0aG0iOiAiYWVzLWdjbSIsICJlbmNyeXB0aW9uX2RhdGEiOiAiYWVzLWdjbSJ9LCAiYWVhZF9iaW5kaW5nIjogdHJ1ZSwgInhvcl9tb2RlIjogImluZGVwZW5kZW50IiwgImVuY3J5cHRlZF9hdCI6ICIyMDI2LTA5LTE4VDA2OjQ2OjIwWiJ9
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `17a6e1a5abb75bb5514924b27e4014c9` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f72640000001017a6e1a5abb75bb5514924b27e4014c900000000` |
| `x` | `e6307703c82f5d85fbffa00138cd49a7f00f2e67adceb36e326a5a7a1c092a8d` |
| `cs.sha256` | `979e243e8df34f5981c3940efddd258c` |
| `C0` | `e6307703c82f5d85fbffa00138cd49a7f00f2e67adceb36e326a5a7a1c092a8d` |
| `C.sha256` | `c91bb10a9f4ca3b39c37a03b2d36cf6d822370e585e50616af4261f188ff328f` |
| `cs.balloon` | `d813ec88e0900c924e91a7709fd1339e` |
| `C.balloon` | `f58a69c23aa1cb57919367412d6b13793c8aad8ccb8399bdbd390266ae85c0e5` |
| `K` | `daa1afcb6dc23561f65b677b389095b34ea6f30ee3a82cc5201139ed3a73d8e7` |
| `key` | `50d35d9dea05794d95ada44d9f358cd2943600f5667473fbe4e853c90eda87c2` |
| `aad_len` | `1504` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.6 v14 with a RandomX component (light mode, 1 round)
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_randomx.enc`; password `spec-vector-password`; size 1609 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 14,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "jGTdoy1XBobCrr65w0rkWA==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "randomx": {
    "enabled": true,
    "rounds": 1,
    "mode": "light",
    "height": 1,
    "hash_len": 32
   }
  }
 },
 "hashes": {},
 "encryption": {
  "algorithm": "aes-gcm",
  "encryption_data": "aes-gcm"
 },
 "aead_binding": true,
 "xor_mode": "independent"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiakdUZG95MVhCb2JDcnI2NXcwcmtXQT09IiwgImhhc2hfY29uZmlnIjogeyJzaGE1MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhMzg0IjogeyJyb3VuZHMiOiAwfSwgInNoYTI1NiI6IHsicm91bmRzIjogMn0sICJzaGEyMjQiOiB7InJvdW5kcyI6IDB9LCAic2hhM181MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhM18zODQiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yNTYiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yMjQiOiB7InJvdW5kcyI6IDB9LCAiYmxha2UyYiI6IHsicm91bmRzIjogMH0sICJibGFrZTMiOiB7InJvdW5kcyI6IDB9LCAic2hha2UyNTYiOiB7InJvdW5kcyI6IDB9LCAic2hha2UxMjgiOiB7InJvdW5kcyI6IDB9LCAid2hpcmxwb29sIjogeyJyb3VuZHMiOiAwfX0sICJrZGZfY29uZmlnIjogeyJzY3J5cHQiOiB7ImVuYWJsZWQiOiBmYWxzZSwgIm4iOiAxNjM4NCwgInIiOiA4LCAicCI6IDEsICJyb3VuZHMiOiAwfSwgImFyZ29uMiI6IHsiZW5hYmxlZCI6IGZhbHNlLCAidGltZV9jb3N0IjogMywgIm1lbW9yeV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJoYXNoX2xlbiI6IDMyLCAidHlwZSI6IDIsICJyb3VuZHMiOiAwfSwgImJhbGxvb24iOiB7ImVuYWJsZWQiOiBmYWxzZSwgInRpbWVfY29zdCI6IDMsICJzcGFjZV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJyb3VuZHMiOiAwfSwgImhrZGYiOiB7ImVuYWJsZWQiOiBmYWxzZSwgInJvdW5kcyI6IDEsICJhbGdvcml0aG0iOiAic2hhMjU2IiwgImluZm8iOiAib3BlbnNzbF9lbmNyeXB0X2hrZGYifSwgInJhbmRvbXgiOiB7ImVuYWJsZWQiOiB0cnVlLCAicm91bmRzIjogMSwgIm1vZGUiOiAibGlnaHQiLCAiaGVpZ2h0IjogMSwgImhhc2hfbGVuIjogMzJ9fX0sICJoYXNoZXMiOiB7fSwgImVuY3J5cHRpb24iOiB7ImFsZ29yaXRobSI6ICJhZXMtZ2NtIiwgImVuY3J5cHRpb25fZGF0YSI6ICJhZXMtZ2NtIn0sICJhZWFkX2JpbmRpbmciOiB0cnVlLCAieG9yX21vZGUiOiAiaW5kZXBlbmRlbnQiLCAiZW5jcnlwdGVkX2F0IjogIjIwMjYtMDktMThUMDY6NDY6MjFaIn0=
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `8c64dda32d570686c2aebeb9c34ae458` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f7264000000108c64dda32d570686c2aebeb9c34ae45800000000` |
| `x` | `5530acc7b5ea56ff96e41d74d15df9b9f509bd86ad43afcd920f8c801fe36d32` |
| `cs.sha256` | `c2108559090cbbc39ca73a7a82473100` |
| `C0` | `5530acc7b5ea56ff96e41d74d15df9b9f509bd86ad43afcd920f8c801fe36d32` |
| `C.sha256` | `99d8a2e0abfa5d50529452657f9c6ccc72df2596dd2f480ef2901e5c26f35144` |
| `cs.randomx` | `022c8854ec2a8646dcd6175fe14721bc` |
| `C.randomx` | `1c696d2639e0ec2cbdebbaeb17ad6442a987b92124888dc7e21bffd45573c549` |
| `K` | `d081630127f0e783799bf5fab96cf1372e51213154e46a0482846d086c63f93f` |
| `key` | `523424f075b9efff92df5d2dea4c47a4fa32e4e4fb70c71d4c9bcb0eea2943a3` |
| `aad_len` | `1508` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.7 v14, XChaCha20-Poly1305 nonce format 2
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_xchacha.enc`; password `spec-vector-password`; size 1685 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 14,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "m09St+z4Wk7sQMXWDtE6ug==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 64,
    "r": 1,
    "p": 1,
    "rounds": 10
   }
  }
 },
 "hashes": {},
 "encryption": {
  "algorithm": "xchacha20-poly1305",
  "encryption_data": "chacha20-poly1305",
  "xchacha_nonce_format": 2
 },
 "aead_binding": true,
 "xor_mode": "independent"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAibTA5U3QrejRXazdzUU1YV0R0RTZ1Zz09IiwgImhhc2hfY29uZmlnIjogeyJzaGE1MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhMzg0IjogeyJyb3VuZHMiOiAwfSwgInNoYTI1NiI6IHsicm91bmRzIjogMn0sICJzaGEyMjQiOiB7InJvdW5kcyI6IDB9LCAic2hhM181MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhM18zODQiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yNTYiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yMjQiOiB7InJvdW5kcyI6IDB9LCAiYmxha2UyYiI6IHsicm91bmRzIjogMH0sICJibGFrZTMiOiB7InJvdW5kcyI6IDB9LCAic2hha2UyNTYiOiB7InJvdW5kcyI6IDB9LCAic2hha2UxMjgiOiB7InJvdW5kcyI6IDB9LCAid2hpcmxwb29sIjogeyJyb3VuZHMiOiAwfX0sICJrZGZfY29uZmlnIjogeyJzY3J5cHQiOiB7ImVuYWJsZWQiOiB0cnVlLCAibiI6IDY0LCAiciI6IDEsICJwIjogMSwgInJvdW5kcyI6IDEwfSwgImFyZ29uMiI6IHsiZW5hYmxlZCI6IGZhbHNlLCAidGltZV9jb3N0IjogMywgIm1lbW9yeV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJoYXNoX2xlbiI6IDMyLCAidHlwZSI6IDIsICJyb3VuZHMiOiAwfSwgImJhbGxvb24iOiB7ImVuYWJsZWQiOiBmYWxzZSwgInRpbWVfY29zdCI6IDMsICJzcGFjZV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJyb3VuZHMiOiAwfSwgImhrZGYiOiB7ImVuYWJsZWQiOiBmYWxzZSwgInJvdW5kcyI6IDEsICJhbGdvcml0aG0iOiAic2hhMjU2IiwgImluZm8iOiAib3BlbnNzbF9lbmNyeXB0X2hrZGYifSwgInJhbmRvbXgiOiB7ImVuYWJsZWQiOiBmYWxzZSwgInJvdW5kcyI6IDAsICJtb2RlIjogImxpZ2h0IiwgImhlaWdodCI6IDEsICJoYXNoX2xlbiI6IDMyfX19LCAiaGFzaGVzIjoge30sICJlbmNyeXB0aW9uIjogeyJhbGdvcml0aG0iOiAieGNoYWNoYTIwLXBvbHkxMzA1IiwgImVuY3J5cHRpb25fZGF0YSI6ICJjaGFjaGEyMC1wb2x5MTMwNSIsICJ4Y2hhY2hhX25vbmNlX2Zvcm1hdCI6IDJ9LCAiYWVhZF9iaW5kaW5nIjogdHJ1ZSwgInhvcl9tb2RlIjogImluZGVwZW5kZW50IiwgImVuY3J5cHRlZF9hdCI6ICIyMDI2LTA5LTE4VDA2OjQ2OjE0WiJ9
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `9b4f52b7ecf85a4eec40c5d60ed13aba` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f7264000000109b4f52b7ecf85a4eec40c5d60ed13aba00000000` |
| `x` | `3ddd45f439f92a69b6eeabe1834904eda095e3d3e2f83153c38ec743e3aa2efa` |
| `cs.sha256` | `3bf83711487bfbb71a234aabccfab17f` |
| `C0` | `3ddd45f439f92a69b6eeabe1834904eda095e3d3e2f83153c38ec743e3aa2efa` |
| `C.sha256` | `f17b71d6c3eb5f013e33b497e7aebe803d7ea20cebc548241e8b5c0b2251d24f` |
| `cs.scrypt` | `907e81ffaec0d02ca15e46f8c513c9e9` |
| `C.scrypt` | `53adc6e33e54743dd652c78d6c9bc943b144502dd3d352f21744804fe396695a` |
| `K` | `9f0bf2c1c44601555e8fd8fb087c732e2caf11f2daee2b85ca411b07226d95ef` |
| `key` | `6f7764129f8ed4d154b4ae0ce896037e17711e31889e1fb22d5a8d1f5e192fba` |
| `aad_len` | `1568` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.8 v14, AES-SIV (64-byte key)
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_aessiv.enc`; password `spec-vector-password`; size 1609 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 14,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "TMiqI002BnAsBGqhs9/luw==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 64,
    "r": 1,
    "p": 1,
    "rounds": 10
   }
  }
 },
 "hashes": {},
 "encryption": {
  "algorithm": "aes-siv",
  "encryption_data": "aes-gcm"
 },
 "aead_binding": true,
 "xor_mode": "independent"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiVE1pcUkwMDJCbkFzQkdxaHM5L2x1dz09IiwgImhhc2hfY29uZmlnIjogeyJzaGE1MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhMzg0IjogeyJyb3VuZHMiOiAwfSwgInNoYTI1NiI6IHsicm91bmRzIjogMn0sICJzaGEyMjQiOiB7InJvdW5kcyI6IDB9LCAic2hhM181MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhM18zODQiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yNTYiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yMjQiOiB7InJvdW5kcyI6IDB9LCAiYmxha2UyYiI6IHsicm91bmRzIjogMH0sICJibGFrZTMiOiB7InJvdW5kcyI6IDB9LCAic2hha2UyNTYiOiB7InJvdW5kcyI6IDB9LCAic2hha2UxMjgiOiB7InJvdW5kcyI6IDB9LCAid2hpcmxwb29sIjogeyJyb3VuZHMiOiAwfX0sICJrZGZfY29uZmlnIjogeyJzY3J5cHQiOiB7ImVuYWJsZWQiOiB0cnVlLCAibiI6IDY0LCAiciI6IDEsICJwIjogMSwgInJvdW5kcyI6IDEwfSwgImFyZ29uMiI6IHsiZW5hYmxlZCI6IGZhbHNlLCAidGltZV9jb3N0IjogMywgIm1lbW9yeV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJoYXNoX2xlbiI6IDMyLCAidHlwZSI6IDIsICJyb3VuZHMiOiAwfSwgImJhbGxvb24iOiB7ImVuYWJsZWQiOiBmYWxzZSwgInRpbWVfY29zdCI6IDMsICJzcGFjZV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJyb3VuZHMiOiAwfSwgImhrZGYiOiB7ImVuYWJsZWQiOiBmYWxzZSwgInJvdW5kcyI6IDEsICJhbGdvcml0aG0iOiAic2hhMjU2IiwgImluZm8iOiAib3BlbnNzbF9lbmNyeXB0X2hrZGYifSwgInJhbmRvbXgiOiB7ImVuYWJsZWQiOiBmYWxzZSwgInJvdW5kcyI6IDAsICJtb2RlIjogImxpZ2h0IiwgImhlaWdodCI6IDEsICJoYXNoX2xlbiI6IDMyfX19LCAiaGFzaGVzIjoge30sICJlbmNyeXB0aW9uIjogeyJhbGdvcml0aG0iOiAiYWVzLXNpdiIsICJlbmNyeXB0aW9uX2RhdGEiOiAiYWVzLWdjbSJ9LCAiYWVhZF9iaW5kaW5nIjogdHJ1ZSwgInhvcl9tb2RlIjogImluZGVwZW5kZW50IiwgImVuY3J5cHRlZF9hdCI6ICIyMDI2LTA5LTE4VDA2OjQ2OjE0WiJ9
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `4cc8aa234d3606702c046aa1b3dfe5bb` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f7264000000104cc8aa234d3606702c046aa1b3dfe5bb00000000` |
| `x` | `ac7615000589387a179a7574f4af0e9bf365779b118952afed915963752dcf1c` |
| `cs.sha256` | `ca61151aa9d15737a83a4fe014474dc3` |
| `C0` | `97e58de64ca2cd5d9d3c176aa42f202e08d54b3841f7568eee2dfba0fc277685aede4532789ba8eaf264d47f7067d71727ee7353582b9380b6459470c2c848aa` |
| `C.sha256` | `3d0d6072370e7046829a07e85df22687bcdd3ac66ef57d8d808d09ce85d3fc52577562667200f6040be7eec85f05fdbb9e72fa5363adc3808947fefe049cc7cf` |
| `cs.scrypt` | `a91694bc47db9e7465cc9bcc38ba2aa3` |
| `C.scrypt` | `ac2f135c712ca7b1120d09e3bbbb105966140cd880322ff61ce95963041fa2e3645211b7d1a211d29e8dee3aaaa84b4c371b911746e127a853812a7076cac0ff` |
| `K` | `06c7fec80a801aaa0dab1961426616f0d21c7d26af3004f57249ab0d7deb28349df936e3db394f3c670ed48d85ca61e08e8718177d6777a86c8340feb09e4f9a` |
| `key` | `5289154d4589d930226236ac1b26a9952881dd2cff0ddc6239ba21b04bbb985af715c12d08f14020feee1ae2fb783904608f410fa020fafe1403c54a079f7245` |
| `aad_len` | `1504` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.9 v14, Fernet (independent path: key = urlsafe_b64(K))
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_fernet.enc`; password `spec-vector-password`; size 1777 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 14,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "2bqfiQVtONpInWCYAAJO2Q==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 64,
    "r": 1,
    "p": 1,
    "rounds": 10
   }
  }
 },
 "hashes": {
  "encrypted_hash": "44ba83e0ec8ec552804c908523b4234eac83d76969b1257c325fb9306e83c69f"
 },
 "encryption": {
  "algorithm": "fernet",
  "encryption_data": "aes-gcm"
 },
 "xor_mode": "independent"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiMmJxZmlRVnRPTnBJbldDWUFBSk8yUT09IiwgImhhc2hfY29uZmlnIjogeyJzaGE1MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhMzg0IjogeyJyb3VuZHMiOiAwfSwgInNoYTI1NiI6IHsicm91bmRzIjogMn0sICJzaGEyMjQiOiB7InJvdW5kcyI6IDB9LCAic2hhM181MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhM18zODQiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yNTYiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yMjQiOiB7InJvdW5kcyI6IDB9LCAiYmxha2UyYiI6IHsicm91bmRzIjogMH0sICJibGFrZTMiOiB7InJvdW5kcyI6IDB9LCAic2hha2UyNTYiOiB7InJvdW5kcyI6IDB9LCAic2hha2UxMjgiOiB7InJvdW5kcyI6IDB9LCAid2hpcmxwb29sIjogeyJyb3VuZHMiOiAwfX0sICJrZGZfY29uZmlnIjogeyJzY3J5cHQiOiB7ImVuYWJsZWQiOiB0cnVlLCAibiI6IDY0LCAiciI6IDEsICJwIjogMSwgInJvdW5kcyI6IDEwfSwgImFyZ29uMiI6IHsiZW5hYmxlZCI6IGZhbHNlLCAidGltZV9jb3N0IjogMywgIm1lbW9yeV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJoYXNoX2xlbiI6IDMyLCAidHlwZSI6IDIsICJyb3VuZHMiOiAwfSwgImJhbGxvb24iOiB7ImVuYWJsZWQiOiBmYWxzZSwgInRpbWVfY29zdCI6IDMsICJzcGFjZV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJyb3VuZHMiOiAwfSwgImhrZGYiOiB7ImVuYWJsZWQiOiBmYWxzZSwgInJvdW5kcyI6IDEsICJhbGdvcml0aG0iOiAic2hhMjU2IiwgImluZm8iOiAib3BlbnNzbF9lbmNyeXB0X2hrZGYifSwgInJhbmRvbXgiOiB7ImVuYWJsZWQiOiBmYWxzZSwgInJvdW5kcyI6IDAsICJtb2RlIjogImxpZ2h0IiwgImhlaWdodCI6IDEsICJoYXNoX2xlbiI6IDMyfX19LCAiaGFzaGVzIjogeyJlbmNyeXB0ZWRfaGFzaCI6ICI0NGJhODNlMGVjOGVjNTUyODA0YzkwODUyM2I0MjM0ZWFjODNkNzY5NjliMTI1N2MzMjVmYjkzMDZlODNjNjlmIn0sICJlbmNyeXB0aW9uIjogeyJhbGdvcml0aG0iOiAiZmVybmV0IiwgImVuY3J5cHRpb25fZGF0YSI6ICJhZXMtZ2NtIn0sICJ4b3JfbW9kZSI6ICJpbmRlcGVuZGVudCIsICJlbmNyeXB0ZWRfYXQiOiAiMjAyNi0wOS0xOFQwNjo0NjoxNVoifQ==
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `d9ba9f89056d38da489d609800024ed9` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f726400000010d9ba9f89056d38da489d609800024ed900000000` |
| `x` | `88db66e6b34d0f37c9f8f352d71038e53979bda8a63c2ee535d7cecb520d9186` |
| `cs.sha256` | `23faf118ec04577250f2c30e8f83da53` |
| `C0` | `88db66e6b34d0f37c9f8f352d71038e53979bda8a63c2ee535d7cecb520d9186` |
| `C.sha256` | `0e0609e0839cecaa5aeb4bd3dc6e877be9c6ea8d263d42ab03d1d690be5c53b8` |
| `cs.scrypt` | `fa39b6aa8052f41b8749ae7d58c56c72` |
| `C.scrypt` | `437146f1423d910cd609ee75a7cb87c2456e7976a0983e8fc0f68989f5424fc6` |
| `K` | `c5ac29f772ec7291451a56f4acb5385c95d12e53209952c1f6f091d219138df8` |
| `key` | `7861777039334c7363704646476c6230724c5534584a58524c6c4d676d564c423976435230686b546a66673d` |
| `aad_len` | `None` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.10 v14 cascade aes-256-gcm → chacha20-poly1305
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_cascade.enc`; password `spec-vector-password`; size 2029 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 14,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "+5TosYmEdHRmdkpOXZk37g==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 64,
    "r": 1,
    "p": 1,
    "rounds": 10
   }
  }
 },
 "hashes": {},
 "encryption": {
  "cascade": true,
  "cipher_chain": [
   "aes-256-gcm",
   "chacha20-poly1305"
  ],
  "hkdf_hash": "sha256",
  "cascade_salt": "vprJYFoBgbdN/s5Ym2KE4o9V/72EGW+oU0viI1Y7dmo=",
  "layer_info": [
   {
    "cipher": "aes-256-gcm",
    "key_size": 32,
    "tag_size": 16
   },
   {
    "cipher": "chacha20-poly1305",
    "key_size": 32,
    "tag_size": 16
   }
  ],
  "total_overhead": 32,
  "pq_security_bits": 128
 },
 "aead_binding": true,
 "xor_mode": "independent"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiKzVUb3NZbUVkSFJtZGtwT1haazM3Zz09IiwgImhhc2hfY29uZmlnIjogeyJzaGE1MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhMzg0IjogeyJyb3VuZHMiOiAwfSwgInNoYTI1NiI6IHsicm91bmRzIjogMn0sICJzaGEyMjQiOiB7InJvdW5kcyI6IDB9LCAic2hhM181MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhM18zODQiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yNTYiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yMjQiOiB7InJvdW5kcyI6IDB9LCAiYmxha2UyYiI6IHsicm91bmRzIjogMH0sICJibGFrZTMiOiB7InJvdW5kcyI6IDB9LCAic2hha2UyNTYiOiB7InJvdW5kcyI6IDB9LCAic2hha2UxMjgiOiB7InJvdW5kcyI6IDB9LCAid2hpcmxwb29sIjogeyJyb3VuZHMiOiAwfX0sICJrZGZfY29uZmlnIjogeyJzY3J5cHQiOiB7ImVuYWJsZWQiOiB0cnVlLCAibiI6IDY0LCAiciI6IDEsICJwIjogMSwgInJvdW5kcyI6IDEwfSwgImFyZ29uMiI6IHsiZW5hYmxlZCI6IGZhbHNlLCAidGltZV9jb3N0IjogMywgIm1lbW9yeV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJoYXNoX2xlbiI6IDMyLCAidHlwZSI6IDIsICJyb3VuZHMiOiAwfSwgImJhbGxvb24iOiB7ImVuYWJsZWQiOiBmYWxzZSwgInRpbWVfY29zdCI6IDMsICJzcGFjZV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJyb3VuZHMiOiAwfSwgImhrZGYiOiB7ImVuYWJsZWQiOiBmYWxzZSwgInJvdW5kcyI6IDEsICJhbGdvcml0aG0iOiAic2hhMjU2IiwgImluZm8iOiAib3BlbnNzbF9lbmNyeXB0X2hrZGYifSwgInJhbmRvbXgiOiB7ImVuYWJsZWQiOiBmYWxzZSwgInJvdW5kcyI6IDAsICJtb2RlIjogImxpZ2h0IiwgImhlaWdodCI6IDEsICJoYXNoX2xlbiI6IDMyfX19LCAiaGFzaGVzIjoge30sICJlbmNyeXB0aW9uIjogeyJjYXNjYWRlIjogdHJ1ZSwgImNpcGhlcl9jaGFpbiI6IFsiYWVzLTI1Ni1nY20iLCAiY2hhY2hhMjAtcG9seTEzMDUiXSwgImhrZGZfaGFzaCI6ICJzaGEyNTYiLCAiY2FzY2FkZV9zYWx0IjogInZwckpZRm9CZ2JkTi9zNVltMktFNG85Vi83MkVHVytvVTB2aUkxWTdkbW89IiwgImxheWVyX2luZm8iOiBbeyJjaXBoZXIiOiAiYWVzLTI1Ni1nY20iLCAia2V5X3NpemUiOiAzMiwgInRhZ19zaXplIjogMTZ9LCB7ImNpcGhlciI6ICJjaGFjaGEyMC1wb2x5MTMwNSIsICJrZXlfc2l6ZSI6IDMyLCAidGFnX3NpemUiOiAxNn1dLCAidG90YWxfb3ZlcmhlYWQiOiAzMiwgInBxX3NlY3VyaXR5X2JpdHMiOiAxMjh9LCAiYWVhZF9iaW5kaW5nIjogdHJ1ZSwgImVuY3J5cHRlZF9hdCI6ICIyMDI2LTA5LTE4VDA2OjQ4OjI2WiIsICJ4b3JfbW9kZSI6ICJpbmRlcGVuZGVudCJ9
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `fb94e8b18984747466764a4e5d9937ee` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f726400000010fb94e8b18984747466764a4e5d9937ee00000000` |
| `x` | `fa0fe0fd6c0001ac170194eb4e5dd9e810bdb8cfc1d6b1ef044f075c492599cf` |
| `cs.sha256` | `471581f673d5b0262468fab7eb0e5208` |
| `C0` | `fa0fe0fd6c0001ac170194eb4e5dd9e810bdb8cfc1d6b1ef044f075c492599cf` |
| `C.sha256` | `0a67f714f36d52035bdf62f75b9f974c4b0d8c984094ea71e8195426bf7f57e6` |
| `cs.scrypt` | `321cd7302fdf5602e7a0808f23bfd6c2` |
| `C.scrypt` | `08805bd2e3a82786746298f767a814ccf830938af0bc2accb18f453cee5c7d7b` |
| `K` | `f8e84c3b7cc5742938bc6eeb726a5a68a380a7dd71fe71525dd916461806b352` |
| `key` | `f8e84c3b7cc5742938bc6eeb726a5a68a380a7dd71fe71525dd916461806b352` |
| `aad_len` | `1892` |
| `cascade.layer0.salt` | `e3ed805c4f38cf5583992408eee52e30381cc8a20a2f34f8221d2e35316ab377` |
| `cascade.layer0.key` | `c06f4089225f53fba228cabc2e8146404d56740e00074677a887268edee2ec29` |
| `cascade.layer1.salt` | `a72476e5eab9ff7883bab13e451af8d4c554c0e9efd1a6f970fa9598e6a12204` |
| `cascade.layer1.key` | `c11c6e26e5ef0d07bf88a2ba11f8d2da60c76f31bd4c16f9662aacae53d98985` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.11 v14 streaming, AES-GCM, one chunk (fixture corpus)
File: `openssl_encrypt/unittests/testfiles/format_spec/corpus/format_versions/v14_streaming.enc`; password `fixture-corpus-password-2026`; size 930 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 14,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "m3Xr7HTxXEthXtpKisCceg==",
  "hash_config": {
   "sha256": {
    "rounds": 10
   }
  },
  "kdf_config": {
   "pbkdf2": {
    "rounds": 1000
   }
  }
 },
 "hashes": {
  "original_hash": "eea74adbd2d3bae16de2c35ff48c714c303dd0dcc5095beadb450cd6b8805fa4"
 },
 "encryption": {
  "cascade": false,
  "algorithm": "aes-gcm",
  "encryption_data": "aes-gcm",
  "pq_security_bits": 128
 },
 "aead_binding": true,
 "streaming": {
  "enabled": true,
  "chunk_size": 1024,
  "chunk_count": 1,
  "nonce_prefix": "lT+AlcvzMYswxcQN6XhvGQ=="
 },
 "xor_mode": "independent"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAibTNYcjdIVHhYRXRoWHRwS2lzQ2NlZz09IiwgImhhc2hfY29uZmlnIjogeyJzaGEyNTYiOiB7InJvdW5kcyI6IDEwfX0sICJrZGZfY29uZmlnIjogeyJwYmtkZjIiOiB7InJvdW5kcyI6IDEwMDB9fX0sICJoYXNoZXMiOiB7Im9yaWdpbmFsX2hhc2giOiAiZWVhNzRhZGJkMmQzYmFlMTZkZTJjMzVmZjQ4YzcxNGMzMDNkZDBkY2M1MDk1YmVhZGI0NTBjZDZiODgwNWZhNCJ9LCAiZW5jcnlwdGlvbiI6IHsiY2FzY2FkZSI6IGZhbHNlLCAiYWxnb3JpdGhtIjogImFlcy1nY20iLCAiZW5jcnlwdGlvbl9kYXRhIjogImFlcy1nY20iLCAicHFfc2VjdXJpdHlfYml0cyI6IDEyOH0sICJhZWFkX2JpbmRpbmciOiB0cnVlLCAiZW5jcnlwdGVkX2F0IjogIjIwMjYtMDctMTBUMTE6MDk6MjhaIiwgInN0cmVhbWluZyI6IHsiZW5hYmxlZCI6IHRydWUsICJjaHVua19zaXplIjogMTAyNCwgImNodW5rX2NvdW50IjogMSwgIm5vbmNlX3ByZWZpeCI6ICJsVCtBbGN2ek1Zc3d4Y1FONlhodkdRPT0ifSwgInhvcl9tb2RlIjogImluZGVwZW5kZW50In0=
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `9b75ebec74f15c4b615eda4a8ac09c7a` |
| `seed_tlv` | `0000001c666978747572652d636f727075732d70617373776f72642d32303236000000109b75ebec74f15c4b615eda4a8ac09c7a00000000` |
| `x` | `9db5c0cb6e5d1726362130221626908933c0041267ac0a998d690d25644ea541` |
| `cs.sha256` | `949a3f8972e30d443f76f6892f2a1771` |
| `C0` | `9db5c0cb6e5d1726362130221626908933c0041267ac0a998d690d25644ea541` |
| `C.sha256` | `121182f3df4a768f466bffcf5537f4bc91392f834f93bb80bff0cd101b6e42a6` |
| `K` | `8fa44238b11761a9704acfed43116435a2f92b91283fb1193299c0357f20e7e7` |
| `key` | `70fd3b30b30b865695159d1abef527e9f0922db802cabb6ec214b6f431af2059` |
| `aad_len` | `804` |
| `stream.nonce0` | `25208cea4b2c29a7013e2500` |
| `stream.aad0` | `65794a6d62334a7459585266646d567963326c7662694936494445304c4341696257396b5a53493649434a7a655731745a58527961574d694c4341695a47567961585a6864476c76626c396a6232356d615763694f694237496e4e68624851694f69416962544e59636a6449564868595258526f5748527753326c7a51324e6c5a7a303949697767496d686863326866593239755a6d6c6e496a6f6765794a7a614745794e5459694f694237496e4a766457356b63794936494445776658307349434a725a475a66593239755a6d6c6e496a6f6765794a77596d746b5a6a49694f694237496e4a766457356b63794936494445774d4442396658307349434a6f59584e6f5a584d694f694237496d397961576470626d467358326868633267694f6941695a5756684e7a52685a474a6b4d6d517a596d466c4d545a6b5a544a6a4d7a566d5a6a5134597a63784e474d7a4d444e6b5a44426b59324d314d446b31596d56685a4749304e54426a5a445a694f4467774e575a684e434a394c4341695a57356a636e6c7764476c7662694936494873695932467a5932466b5a53493649475a6862484e6c4c4341695957786e62334a7064476874496a6f67496d466c6379316e593230694c4341695a57356a636e6c7764476c76626c396b59585268496a6f67496d466c6379316e593230694c434169634846666332566a64584a7064486c66596d6c3063794936494445794f48307349434a685a57466b58324a70626d5270626d63694f694230636e566c4c4341695a57356a636e6c776447566b58324630496a6f67496a49774d6a59744d4463744d5442554d5445364d446b364d6a686149697767496e4e30636d566862576c755a794936494873695a573568596d786c5a434936494852796457557349434a6a614856756131397a6158706c496a6f674d5441794e437767496d4e6f6457357258324e7664573530496a6f674d537767496d3576626d4e6c583342795a575a706543493649434a735643744262474e32656b315a633364345931464f4e6c686f646b64525054306966537767496e6876636c39746232526c496a6f67496d6c755a4756775a57356b5a573530496e303d3a000000003a00000001` |
| `stream.hmac_key` | `f8a855f907b27b06d54b8511eee387728e95b888156a44cac24cd4ca1278b84c` |

Plaintext (57 bytes): `b'openssl_encrypt format-version fixture corpus 2026-07-10\n'`; SHA-256 `eea74adbd2d3bae16de2c35ff48c714c303dd0dcc5095beadb450cd6b8805fa4`.

### 13.12 v12 streaming (shared component salt)
File: `openssl_encrypt/unittests/testfiles/format_spec/corpus/format_versions/v12_streaming.enc`; password `fixture-corpus-password-2026`; size 894 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 12,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "omkLjena7AsLyBuA11Rg9w==",
  "hash_config": {
   "sha256": {
    "rounds": 10
   }
  },
  "kdf_config": {
   "pbkdf2": {
    "rounds": 1000
   }
  }
 },
 "hashes": {
  "original_hash": "eea74adbd2d3bae16de2c35ff48c714c303dd0dcc5095beadb450cd6b8805fa4"
 },
 "encryption": {
  "cascade": false,
  "algorithm": "aes-gcm",
  "encryption_data": "aes-gcm",
  "pq_security_bits": 128
 },
 "aead_binding": true,
 "streaming": {
  "enabled": true,
  "chunk_size": 1024,
  "chunk_count": 1,
  "nonce_prefix": "flCu7JT85uBw+WN8G70FsQ=="
 }
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDEyLCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAib21rTGplbmE3QXNMeUJ1QTExUmc5dz09IiwgImhhc2hfY29uZmlnIjogeyJzaGEyNTYiOiB7InJvdW5kcyI6IDEwfX0sICJrZGZfY29uZmlnIjogeyJwYmtkZjIiOiB7InJvdW5kcyI6IDEwMDB9fX0sICJoYXNoZXMiOiB7Im9yaWdpbmFsX2hhc2giOiAiZWVhNzRhZGJkMmQzYmFlMTZkZTJjMzVmZjQ4YzcxNGMzMDNkZDBkY2M1MDk1YmVhZGI0NTBjZDZiODgwNWZhNCJ9LCAiZW5jcnlwdGlvbiI6IHsiY2FzY2FkZSI6IGZhbHNlLCAiYWxnb3JpdGhtIjogImFlcy1nY20iLCAiZW5jcnlwdGlvbl9kYXRhIjogImFlcy1nY20iLCAicHFfc2VjdXJpdHlfYml0cyI6IDEyOH0sICJhZWFkX2JpbmRpbmciOiB0cnVlLCAiZW5jcnlwdGVkX2F0IjogIjIwMjYtMDctMTBUMTE6MDk6MjhaIiwgInN0cmVhbWluZyI6IHsiZW5hYmxlZCI6IHRydWUsICJjaHVua19zaXplIjogMTAyNCwgImNodW5rX2NvdW50IjogMSwgIm5vbmNlX3ByZWZpeCI6ICJmbEN1N0pUODV1QncrV044RzcwRnNRPT0ifX0=
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `a2690b8de9daec0b0bc81b80d75460f7` |
| `x` | `5560a1ecdb01a2ff9ef60ec71ae6695eb85f4a9c539a225a6b8c66d52e28b76e` |
| `cs.sha256` | `a2690b8de9daec0b0bc81b80d75460f7` |
| `C0` | `5560a1ecdb01a2ff9ef60ec71ae6695eb85f4a9c539a225a6b8c66d52e28b76e` |
| `C.sha256` | `eb1daae1fefeff1b0d30b5e1abf634fefb17851a7e44613f566912a98105e793` |
| `K` | `be7d0b0d25ff5de493c6bb26b1105da04348cf862dde43653de5747caf2d50fd` |
| `key` | `9fd3c00561ffa06973cb96e3045f13581254554bc605855c35c11244b312e052` |
| `aad_len` | `768` |
| `stream.nonce0` | `42ce335e08fdf29ba68dd651` |
| `stream.hmac_key` | `9758f91f10bf3dc2f0373447108277da2683c24c285ba8a3e65590ee15d11079` |

Plaintext (57 bytes): `b'openssl_encrypt format-version fixture corpus 2026-07-10\n'`; SHA-256 `eea74adbd2d3bae16de2c35ff48c714c303dd0dcc5095beadb450cd6b8805fa4`.

### 13.13 v14 in a keyless hidden container
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_hidden_keyless.enc`; password `spec-vector-password`; size 1261 bytes.
Intermediate values (hex):

| value | bytes |
|---|---|
| `hidden.outer_key` | `43d2378c6115c043393abcfc767aa9b2d7d2dbdfbf7e8527654630e4dc7ea09def43f32f8b7e6f3217c44320c231976b5b0a78c17f3728280687b50261bd1637` |
| `hidden.header_len` | `1128` |
| `salt` | `5f7143db8c19bcc61c03e9c20dd97b82` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f7264000000105f7143db8c19bcc61c03e9c20dd97b8200000000` |
| `x` | `58e377be4f8153a3ad59769675cb4f54686f80f10dd51630a65f06e0ff1baabc` |
| `cs.sha256` | `1f186f4b4c8b16c57a4918e9fed364b3` |
| `C0` | `58e377be4f8153a3ad59769675cb4f54686f80f10dd51630a65f06e0ff1baabc` |
| `C.sha256` | `7ad16beae2276b7388205a3760ecef632987b51ef5f711f5dc0b9d796cbe3f6e` |
| `cs.scrypt` | `fc54d2f550c6f8acaf4cfd5dc609467e` |
| `C.scrypt` | `41b966e2a7bf2eabe099bae1a8d0f064eb27f5f49d8824babba69010f0e17c6e` |
| `K` | `638b7ab60a19167bc5e09640bdf75053aacfc01b65aa237fc1f20b896344e9bc` |
| `key` | `42829bc018f4cb5a16d9bc630f00f143f8124a7c04fa2ae34b79c0bfad5caa14` |
| `aad_len` | `1504` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.14 v14 in a keyed hidden container
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_hidden_keyed.enc`; password `spec-vector-password`; second password `spec-second-password`; size 1261 bytes.
Intermediate values (hex):

| value | bytes |
|---|---|
| `hidden.outer_key` | `ca46daefc3c9ada7186a0bb33c9ef92ba5905ac8f5534476a6f7c39216b1c2651fcd356df664d1833f9354896b6752814a97b3895e379bd79b2cab6ca439691a` |
| `hidden.header_len` | `1128` |
| `salt` | `dbb7eb865a07d31dde1d546b9e277e24` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f726400000010dbb7eb865a07d31dde1d546b9e277e2400000000` |
| `x` | `c20d32c106dbe29884925bd04f6a981b6b0c70a459fd233d6c6f3e1cb066fdd4` |
| `cs.sha256` | `dc1f1a205ad76d482e3a1adba64ef039` |
| `C0` | `c20d32c106dbe29884925bd04f6a981b6b0c70a459fd233d6c6f3e1cb066fdd4` |
| `C.sha256` | `1ccc7aa366e8b9984f8f4130cd01af5f2045eacae9144d74726ec83bf32e2f21` |
| `cs.scrypt` | `ac489cdd2cfea148eff730eab5d6ab73` |
| `C.scrypt` | `d8c869aa86001b1376dee1d60040c6424db88526c3b5130ad368ff618d90d059` |
| `K` | `060921c8e6334013bdc3fb36822bf10606f11f48735c7d43cd690946ced802ac` |
| `key` | `9a7288fec162389f918e2aaab2d0c5e776dfdd9f0bcd2b6e7c17c8b948a98e94` |
| `aad_len` | `1504` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.15 v14, ASCII-armored
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_armor.enc`; password `spec-vector-password`; size 2258 bytes.
Intermediate values (hex):

| value | bytes |
|---|---|
| `armor` | `dearmored` |
| `salt` | `d80f7e20f652e9bd158e7b6b0f2138f1` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f726400000010d80f7e20f652e9bd158e7b6b0f2138f100000000` |
| `x` | `c9514832382b2339eb67be43c485a4b2792a151a70aa1a4294a7c958edd1cfe4` |
| `cs.sha256` | `be6ac5dfcc774e392c9c0b78e2db27fd` |
| `C0` | `c9514832382b2339eb67be43c485a4b2792a151a70aa1a4294a7c958edd1cfe4` |
| `C.sha256` | `ee23bb7696ef4c40e43aa47b87659e341ab7ad1af52643ef60438bf0fa9e0e99` |
| `cs.scrypt` | `250343e175971cbb1bf11751c5181b09` |
| `C.scrypt` | `0d63197e0c7ea64978b6ac23df142e0fa9c85627bf2c253e34c80407d175df2e` |
| `K` | `2a11ea3aa2bac93077ebb61b9cf41489ca55ee273aa07c93c02c46afc63a1e53` |
| `key` | `1c6f88e6c46e121cca852aba9103260a117abdc20fb1eae9696c9bc19fe8d804` |
| `aad_len` | `1504` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.16 envelope file with a passphrase recovery slot (password path; password `1234`)
File: `openssl_encrypt/unittests/testfiles/format_spec/corpus/recovery_slots/passphrase.enc`; password `1234`; size 1421 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 10,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "tyaGTV6qbctTX/T6nCVTKw==",
  "hash_config": {
   "sha256": {
    "rounds": 100
   }
  },
  "kdf_config": {}
 },
 "hashes": {
  "original_hash": "3d8127ae56575d6b8f3687d16bae4059f50266978daec1ccc16015b57886ec88"
 },
 "encryption": {
  "cascade": false,
  "algorithm": "aes-gcm",
  "encryption_data": "aes-gcm",
  "pq_security_bits": 128,
  "wrapped_dek": "dTpnkr105KTI6owA9kuT2cEXEcbWZxUgnumrDVvF7Xzua2CHSmqFR7/EgwV2niz0dns9YYd8D/N+1YWJ",
  "dek_slots": [
   {
    "id": "passphrase-0",
    "type": "passphrase",
    "wrap": "jeEFwujD+RaeCB4iOPwOI8qjsx8pZlpXRPyBQ4ObngWO4oyMIR3npxh+Z9UoKs2RKxgPVASo39x5GCXy",
    "params": {
     "salt": "D0tp4OL0suxggnwOmtuYvQ==",
     "argon2": {
      "time_cost": 1,
      "memory_cost": 8192,
      "parallelism": 1
     }
    }
   }
  ],
  "dek_slots_mac": "Zi6qzNxvmH1NiNlX947vLqODlcTn6jbmpLlYYooQq5c="
 },
 "aead_binding": true
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDEwLCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAidHlhR1RWNnFiY3RUWC9UNm5DVlRLdz09IiwgImhhc2hfY29uZmlnIjogeyJzaGEyNTYiOiB7InJvdW5kcyI6IDEwMH0sICJzaGE1MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yNTYiOiB7InJvdW5kcyI6IDB9LCAic2hhM181MTIiOiB7InJvdW5kcyI6IDB9LCAiYmxha2UyYiI6IHsicm91bmRzIjogMH19LCAia2RmX2NvbmZpZyI6IHt9fSwgImhhc2hlcyI6IHsib3JpZ2luYWxfaGFzaCI6ICIzZDgxMjdhZTU2NTc1ZDZiOGYzNjg3ZDE2YmFlNDA1OWY1MDI2Njk3OGRhZWMxY2NjMTYwMTViNTc4ODZlYzg4In0sICJlbmNyeXB0aW9uIjogeyJjYXNjYWRlIjogZmFsc2UsICJhbGdvcml0aG0iOiAiYWVzLWdjbSIsICJlbmNyeXB0aW9uX2RhdGEiOiAiYWVzLWdjbSIsICJwcV9zZWN1cml0eV9iaXRzIjogMTI4LCAid3JhcHBlZF9kZWsiOiAiZFRwbmtyMTA1S1RJNm93QTlrdVQyY0VYRWNiV1p4VWdudW1yRFZ2RjdYenVhMkNIU21xRlI3L0Vnd1Yybml6MGRuczlZWWQ4RC9OKzFZV0oiLCAiZGVrX3Nsb3RzIjogW3siaWQiOiAicGFzc3BocmFzZS0wIiwgInR5cGUiOiAicGFzc3BocmFzZSIsICJ3cmFwIjogImplRUZ3dWpEK1JhZUNCNGlPUHdPSThxanN4OHBabHBYUlB5QlE0T2JuZ1dPNG95TUlSM25weGgrWjlVb0tzMlJLeGdQVkFTbzM5eDVHQ1h5IiwgInBhcmFtcyI6IHsic2FsdCI6ICJEMHRwNE9MMHN1eGdnbndPbXR1WXZRPT0iLCAiYXJnb24yIjogeyJ0aW1lX2Nvc3QiOiAxLCAibWVtb3J5X2Nvc3QiOiA4MTkyLCAicGFyYWxsZWxpc20iOiAxfX19XSwgImRla19zbG90c19tYWMiOiAiWmk2cXpOeHZtSDFOaU5sWDk0N3ZMcU9EbGNUbjZqYm1wTGxZWW9vUXE1Yz0ifSwgImFlYWRfYmluZGluZyI6IHRydWUsICJlbmNyeXB0ZWRfYXQiOiAiMjAyNi0wNi0yNVQxNDozMTowNFoifQ==
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `b726864d5eaa6dcb535ff4fa9c25532b` |
| `K` | `fa7ae7b862ef42f2a592b0a3ce2d33423507ffd0452c74f216641fb368d0421a` |
| `key` | `8086351ebd6841857375479e6db6e1f9872ff0292bfbe8dcefecab028f127fee` |
| `aad_len` | `296` |
| `envelope.wrap_key` | `f5afa8a68867f65a8778692c59b77476c5a7050079bcaab4ff7acf9e970c58fd` |
| `envelope.dek` | `f1a04a495637da915c2fd3e409784395ff614a49e9f5ef916c36ebff2fc3c2ed` |

### 13.17 v14, AES-256-GCM-SIV
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_aesgcmsiv.enc`; password `spec-vector-password`; size 1613 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 14,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "QYxvu60g9N3WT+8fvIsyWg==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 64,
    "r": 1,
    "p": 1,
    "rounds": 10
   }
  }
 },
 "hashes": {},
 "encryption": {
  "algorithm": "aes-gcm-siv",
  "encryption_data": "aes-gcm"
 },
 "aead_binding": true,
 "xor_mode": "independent"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiUVl4dnU2MGc5TjNXVCs4ZnZJc3lXZz09IiwgImhhc2hfY29uZmlnIjogeyJzaGE1MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhMzg0IjogeyJyb3VuZHMiOiAwfSwgInNoYTI1NiI6IHsicm91bmRzIjogMn0sICJzaGEyMjQiOiB7InJvdW5kcyI6IDB9LCAic2hhM181MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhM18zODQiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yNTYiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yMjQiOiB7InJvdW5kcyI6IDB9LCAiYmxha2UyYiI6IHsicm91bmRzIjogMH0sICJibGFrZTMiOiB7InJvdW5kcyI6IDB9LCAic2hha2UyNTYiOiB7InJvdW5kcyI6IDB9LCAic2hha2UxMjgiOiB7InJvdW5kcyI6IDB9LCAid2hpcmxwb29sIjogeyJyb3VuZHMiOiAwfX0sICJrZGZfY29uZmlnIjogeyJzY3J5cHQiOiB7ImVuYWJsZWQiOiB0cnVlLCAibiI6IDY0LCAiciI6IDEsICJwIjogMSwgInJvdW5kcyI6IDEwfSwgImFyZ29uMiI6IHsiZW5hYmxlZCI6IGZhbHNlLCAidGltZV9jb3N0IjogMywgIm1lbW9yeV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJoYXNoX2xlbiI6IDMyLCAidHlwZSI6IDIsICJyb3VuZHMiOiAwfSwgImJhbGxvb24iOiB7ImVuYWJsZWQiOiBmYWxzZSwgInRpbWVfY29zdCI6IDMsICJzcGFjZV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJyb3VuZHMiOiAwfSwgImhrZGYiOiB7ImVuYWJsZWQiOiBmYWxzZSwgInJvdW5kcyI6IDEsICJhbGdvcml0aG0iOiAic2hhMjU2IiwgImluZm8iOiAib3BlbnNzbF9lbmNyeXB0X2hrZGYifSwgInJhbmRvbXgiOiB7ImVuYWJsZWQiOiBmYWxzZSwgInJvdW5kcyI6IDAsICJtb2RlIjogImxpZ2h0IiwgImhlaWdodCI6IDEsICJoYXNoX2xlbiI6IDMyfX19LCAiaGFzaGVzIjoge30sICJlbmNyeXB0aW9uIjogeyJhbGdvcml0aG0iOiAiYWVzLWdjbS1zaXYiLCAiZW5jcnlwdGlvbl9kYXRhIjogImFlcy1nY20ifSwgImFlYWRfYmluZGluZyI6IHRydWUsICJ4b3JfbW9kZSI6ICJpbmRlcGVuZGVudCIsICJlbmNyeXB0ZWRfYXQiOiAiMjAyNi0wOS0xOFQwNzozNDowMloifQ==
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `418c6fbbad20f4ddd64fef1fbc8b325a` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f726400000010418c6fbbad20f4ddd64fef1fbc8b325a00000000` |
| `x` | `3d6b768a12e1fd89bed03798c7ef8a602dcf469b15a0c19dc57e4ee787e2d068` |
| `cs.sha256` | `89787dd0e3fb5afdab57a4c2fe2d607a` |
| `C0` | `3d6b768a12e1fd89bed03798c7ef8a602dcf469b15a0c19dc57e4ee787e2d068` |
| `C.sha256` | `41a5d6e7a24b3c9c6ee887907e29089b1273f50d0aa6397bb275c1e9fb61581e` |
| `cs.scrypt` | `2e8c9a32cb2a8e906b0f6705f6fb559c` |
| `C.scrypt` | `328892abef1a871ce1c776a21dadf1deb734fb8fb03763ba4264223c41a196be` |
| `K` | `4e4632c65fb0460931ffc6aaa46b732588884819af319b5c356fad323d221ec8` |
| `key` | `6ad55825042418cbfe3360b50267bba26950e26724abe63620ebaaacd6f0e71b` |
| `aad_len` | `1512` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.18 v14, ChaCha20-Poly1305
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_chacha.enc`; password `spec-vector-password`; size 1633 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 14,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "Hwoefy2ZHVKHKzzPs2iTog==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 64,
    "r": 1,
    "p": 1,
    "rounds": 10
   }
  }
 },
 "hashes": {},
 "encryption": {
  "algorithm": "chacha20-poly1305",
  "encryption_data": "chacha20-poly1305"
 },
 "aead_binding": true,
 "xor_mode": "independent"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiSHdvZWZ5MlpIVktIS3p6UHMyaVRvZz09IiwgImhhc2hfY29uZmlnIjogeyJzaGE1MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhMzg0IjogeyJyb3VuZHMiOiAwfSwgInNoYTI1NiI6IHsicm91bmRzIjogMn0sICJzaGEyMjQiOiB7InJvdW5kcyI6IDB9LCAic2hhM181MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhM18zODQiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yNTYiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yMjQiOiB7InJvdW5kcyI6IDB9LCAiYmxha2UyYiI6IHsicm91bmRzIjogMH0sICJibGFrZTMiOiB7InJvdW5kcyI6IDB9LCAic2hha2UyNTYiOiB7InJvdW5kcyI6IDB9LCAic2hha2UxMjgiOiB7InJvdW5kcyI6IDB9LCAid2hpcmxwb29sIjogeyJyb3VuZHMiOiAwfX0sICJrZGZfY29uZmlnIjogeyJzY3J5cHQiOiB7ImVuYWJsZWQiOiB0cnVlLCAibiI6IDY0LCAiciI6IDEsICJwIjogMSwgInJvdW5kcyI6IDEwfSwgImFyZ29uMiI6IHsiZW5hYmxlZCI6IGZhbHNlLCAidGltZV9jb3N0IjogMywgIm1lbW9yeV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJoYXNoX2xlbiI6IDMyLCAidHlwZSI6IDIsICJyb3VuZHMiOiAwfSwgImJhbGxvb24iOiB7ImVuYWJsZWQiOiBmYWxzZSwgInRpbWVfY29zdCI6IDMsICJzcGFjZV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJyb3VuZHMiOiAwfSwgImhrZGYiOiB7ImVuYWJsZWQiOiBmYWxzZSwgInJvdW5kcyI6IDEsICJhbGdvcml0aG0iOiAic2hhMjU2IiwgImluZm8iOiAib3BlbnNzbF9lbmNyeXB0X2hrZGYifSwgInJhbmRvbXgiOiB7ImVuYWJsZWQiOiBmYWxzZSwgInJvdW5kcyI6IDAsICJtb2RlIjogImxpZ2h0IiwgImhlaWdodCI6IDEsICJoYXNoX2xlbiI6IDMyfX19LCAiaGFzaGVzIjoge30sICJlbmNyeXB0aW9uIjogeyJhbGdvcml0aG0iOiAiY2hhY2hhMjAtcG9seTEzMDUiLCAiZW5jcnlwdGlvbl9kYXRhIjogImNoYWNoYTIwLXBvbHkxMzA1In0sICJhZWFkX2JpbmRpbmciOiB0cnVlLCAieG9yX21vZGUiOiAiaW5kZXBlbmRlbnQiLCAiZW5jcnlwdGVkX2F0IjogIjIwMjYtMDktMThUMDc6MzQ6MDNaIn0=
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `1f0a1e7f2d991d52872b3ccfb36893a2` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f7264000000101f0a1e7f2d991d52872b3ccfb36893a200000000` |
| `x` | `3ddb459b8e6e9970918fcefac6e26038768c449b4490e2dfbd30f9246f00f1b1` |
| `cs.sha256` | `70d5971a4601fe8899dd4a2ba095bb27` |
| `C0` | `3ddb459b8e6e9970918fcefac6e26038768c449b4490e2dfbd30f9246f00f1b1` |
| `C.sha256` | `f02ef92c5b64c9ea9477597073e615b1817e476415d0b6703c16ffe23e938ef0` |
| `cs.scrypt` | `1fe33b7606e2572ccc1494188b734d4a` |
| `C.scrypt` | `cba6ca532fb97b7cc60a9b90ec9840aa671eae59545c0b0fd93fd1a7dab4978c` |
| `K` | `065376e4fab32be6c3f20c1a599c352390ecada6051c5fa05819d7618b27e8cd` |
| `key` | `154cd412313d46a96dce8d9827f208cbaaee5814741c3291d5476407283e4209` |
| `aad_len` | `1532` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.19 v14, Threefish-512-CTR + Poly1305 (64-byte key via HKDF expansion)
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_threefish512.enc`; password `spec-vector-password`; size 1637 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 14,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "rKNm5vnADntQYRJVVqeR/Q==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 64,
    "r": 1,
    "p": 1,
    "rounds": 10
   },
   "hkdf": {
    "enabled": false,
    "rounds": 1,
    "algorithm": "sha256",
    "info": "openssl_encrypt_hkdf"
   }
  }
 },
 "hashes": {},
 "encryption": {
  "algorithm": "threefish-512",
  "encryption_data": "aes-gcm"
 },
 "aead_binding": true,
 "xor_mode": "independent"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAicktObTV2bkFEbnRRWVJKVlZxZVIvUT09IiwgImhhc2hfY29uZmlnIjogeyJzaGE1MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhMzg0IjogeyJyb3VuZHMiOiAwfSwgInNoYTI1NiI6IHsicm91bmRzIjogMn0sICJzaGEyMjQiOiB7InJvdW5kcyI6IDB9LCAic2hhM181MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhM18zODQiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yNTYiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yMjQiOiB7InJvdW5kcyI6IDB9LCAiYmxha2UyYiI6IHsicm91bmRzIjogMH0sICJibGFrZTMiOiB7InJvdW5kcyI6IDB9LCAic2hha2UyNTYiOiB7InJvdW5kcyI6IDB9LCAic2hha2UxMjgiOiB7InJvdW5kcyI6IDB9LCAid2hpcmxwb29sIjogeyJyb3VuZHMiOiAwfX0sICJrZGZfY29uZmlnIjogeyJzY3J5cHQiOiB7ImVuYWJsZWQiOiB0cnVlLCAibiI6IDY0LCAiciI6IDEsICJwIjogMSwgInJvdW5kcyI6IDEwfSwgImFyZ29uMiI6IHsiZW5hYmxlZCI6IGZhbHNlLCAidGltZV9jb3N0IjogMywgIm1lbW9yeV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJoYXNoX2xlbiI6IDMyLCAidHlwZSI6IDIsICJyb3VuZHMiOiAwfSwgImJhbGxvb24iOiB7ImVuYWJsZWQiOiBmYWxzZSwgInRpbWVfY29zdCI6IDMsICJzcGFjZV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJyb3VuZHMiOiAwfSwgImhrZGYiOiB7ImVuYWJsZWQiOiBmYWxzZSwgInJvdW5kcyI6IDEsICJhbGdvcml0aG0iOiAic2hhMjU2IiwgImluZm8iOiAib3BlbnNzbF9lbmNyeXB0X2hrZGYifSwgInJhbmRvbXgiOiB7ImVuYWJsZWQiOiBmYWxzZSwgInJvdW5kcyI6IDAsICJtb2RlIjogImxpZ2h0IiwgImhlaWdodCI6IDEsICJoYXNoX2xlbiI6IDMyfX19LCAiaGFzaGVzIjoge30sICJlbmNyeXB0aW9uIjogeyJhbGdvcml0aG0iOiAidGhyZWVmaXNoLTUxMiIsICJlbmNyeXB0aW9uX2RhdGEiOiAiYWVzLWdjbSJ9LCAiYWVhZF9iaW5kaW5nIjogdHJ1ZSwgInhvcl9tb2RlIjogImluZGVwZW5kZW50IiwgImVuY3J5cHRlZF9hdCI6ICIyMDI2LTA5LTE4VDA3OjMzOjU5WiJ9
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `aca366e6f9c00e7b5061125556a791fd` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f726400000010aca366e6f9c00e7b5061125556a791fd00000000` |
| `x` | `26f5352b7c8e35674b553e5232ae3e5d70027dabc5ad3d9fc22d47380e07d87e` |
| `cs.sha256` | `a113d94307d49acae63a7a9adc9a477f` |
| `cs.scrypt` | `07825c90c2a553f7463835fb718f4767` |
| `C0` | `66979a1eab19e08dd68185ec3cd62d27a9c5c96cb2584064fa0bf40a9f6d8f0d690d5c1ad6991ccc80e2f85300d8197d754468bc936646cd3aa8d0338b243148` |
| `C.sha256` | `3b875aded9e10f835666b0a11b25d673689cdfc75723206bed1033dac25ecafcbb1212b05731c4c86bb8d347c3c1c43f22256450dc53a810c2a7e4a07081daca` |
| `C.scrypt` | `3b4e055f6720c0259b4f7e0da4a86584143de247071cab72a0c0f3d5b2e7687928ad003551e5fb8022757e33df7e76c59b3697531a08b1f0e73025e5d7d01c8d` |
| `K` | `665ec59f15d82f2b1ba84b40835b9ed0d564f4ece267cb7db7db3405efd42d88fab24e9fd04d2384c92f55271c67ab87cc579bbf553d5f2d1f3f11762c75f70f` |
| `key` | `d76d0432100a9be783354b211a7820632772748fa2e1030749df2002feeead3556f6ef6c9b91d7e3909eeffa130776ff10c055c5895d7ac2900d18f3903a99e8` |
| `aad_len` | `1512` |
| `threefish.nonce` | `fca36e5237ffa1de02d629abbb0f958b8d86d0394fe9fac68c94057deb274e2f` |
| `threefish.ciphertext` | `03adb8474825cc0d30562eead84941da51158ba0e2bcabdebb44921c51ec9205299cabd083c19a48486a354c89` |
| `threefish.tag` | `aad20489c0c410577925e20e5765a359` |
| `threefish.poly_key` | `d4725be4c24abdbd2da73435317c05f68cc5d7d536b244a4942387820df9e1bd` |
| `threefish.keystream0` | `57c5dd673950a56e5b764c98b73e2ffa377af38088c9c6aec864fd6a349eb27141f98bbce2bbe3682c0552628374df7430bcd904d805dbce694552783ac4c28f` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.20 v14, Threefish-1024-CTR + Poly1305 (128-byte key)
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_threefish1024.enc`; password `spec-vector-password`; size 1685 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 14,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "HNrpS5EC7anuV45veB+JCw==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 64,
    "r": 1,
    "p": 1,
    "rounds": 10
   },
   "hkdf": {
    "enabled": false,
    "rounds": 1,
    "algorithm": "sha256",
    "info": "openssl_encrypt_hkdf"
   }
  }
 },
 "hashes": {},
 "encryption": {
  "algorithm": "threefish-1024",
  "encryption_data": "aes-gcm"
 },
 "aead_binding": true,
 "xor_mode": "independent"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiSE5ycFM1RUM3YW51VjQ1dmVCK0pDdz09IiwgImhhc2hfY29uZmlnIjogeyJzaGE1MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhMzg0IjogeyJyb3VuZHMiOiAwfSwgInNoYTI1NiI6IHsicm91bmRzIjogMn0sICJzaGEyMjQiOiB7InJvdW5kcyI6IDB9LCAic2hhM181MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhM18zODQiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yNTYiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yMjQiOiB7InJvdW5kcyI6IDB9LCAiYmxha2UyYiI6IHsicm91bmRzIjogMH0sICJibGFrZTMiOiB7InJvdW5kcyI6IDB9LCAic2hha2UyNTYiOiB7InJvdW5kcyI6IDB9LCAic2hha2UxMjgiOiB7InJvdW5kcyI6IDB9LCAid2hpcmxwb29sIjogeyJyb3VuZHMiOiAwfX0sICJrZGZfY29uZmlnIjogeyJzY3J5cHQiOiB7ImVuYWJsZWQiOiB0cnVlLCAibiI6IDY0LCAiciI6IDEsICJwIjogMSwgInJvdW5kcyI6IDEwfSwgImFyZ29uMiI6IHsiZW5hYmxlZCI6IGZhbHNlLCAidGltZV9jb3N0IjogMywgIm1lbW9yeV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJoYXNoX2xlbiI6IDMyLCAidHlwZSI6IDIsICJyb3VuZHMiOiAwfSwgImJhbGxvb24iOiB7ImVuYWJsZWQiOiBmYWxzZSwgInRpbWVfY29zdCI6IDMsICJzcGFjZV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJyb3VuZHMiOiAwfSwgImhrZGYiOiB7ImVuYWJsZWQiOiBmYWxzZSwgInJvdW5kcyI6IDEsICJhbGdvcml0aG0iOiAic2hhMjU2IiwgImluZm8iOiAib3BlbnNzbF9lbmNyeXB0X2hrZGYifSwgInJhbmRvbXgiOiB7ImVuYWJsZWQiOiBmYWxzZSwgInJvdW5kcyI6IDAsICJtb2RlIjogImxpZ2h0IiwgImhlaWdodCI6IDEsICJoYXNoX2xlbiI6IDMyfX19LCAiaGFzaGVzIjoge30sICJlbmNyeXB0aW9uIjogeyJhbGdvcml0aG0iOiAidGhyZWVmaXNoLTEwMjQiLCAiZW5jcnlwdGlvbl9kYXRhIjogImFlcy1nY20ifSwgImFlYWRfYmluZGluZyI6IHRydWUsICJ4b3JfbW9kZSI6ICJpbmRlcGVuZGVudCIsICJlbmNyeXB0ZWRfYXQiOiAiMjAyNi0wOS0xOFQwNzozNDowMVoifQ==
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `1cdae94b9102eda9ee578e6f781f890b` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f7264000000101cdae94b9102eda9ee578e6f781f890b00000000` |
| `x` | `4738b5926cb441621f46afeb2d6aaab24f3e5db0969740c17628ebc364d476bf` |
| `cs.sha256` | `372b91ebf259f81bd5f220142f3d6378` |
| `cs.scrypt` | `2e4a804cf4de34f6fd1a1ada65c3f92f` |
| `C0` | `e88cc7a307fa722402fb2a2185c8fa8e38581f1b0c9531790c6733b489493015ca2b2b2b651878f84d8648377b8465a4495ea8a88a7328d4e54864b8b6d8b9123e27593fdd1a6b7f4cadafe1a36f5f62112d8a603c6e39afce99a1739e083b30ea1db0005c282b770ce47cbb926fd70fccf573c40d987821e5d6f99b670bf1e5` |
| `C.sha256` | `24890e330c0f52df6b265790a44a1b19f1ccda50a32805ce8e9818bcabb2e90a698ab12c7f29d8606aa9296447a6781714bcb5e68d71e632c5a42e22bb89d6e5ce2ea015112be5e93bc8c69dab1e0157a0275db68620bc6b76def3d8ae04458cd1458e8c42910e7d75d47b0e65d34dbb73e157e92d9dcb9a849d0ac92eccc316` |
| `C.scrypt` | `dfa807a0cd830415f846dcb3acf12f2000f7b4fcd2541eeb8d58f484733e280d651ec9d417fa1928f30ee139fc0eed0ae3fc987c3d70bf4e49d2edc8849114c94503302ee46111434d584c4497b07f877fbc106e4e33c7afd4468809e227b255bf940fe47443ddc37c81a7433fc9c14ee4066566798d6cd551f01dd023de8acf` |
| `K` | `13adce30c67624ee919ba1028d73ceb7c96371b77de92a5c0fa7df8c51c5f112c6bf53d30dcbb9b0d421806ac02cf0b9be1e85323a7271a8693ea75289c07b3eb50ac90428509fd53a3d25389fc121b2ceb6c7b8f47d426b6c01daa2d22bcce984cc31686afaf8c905b1a0f6c8755bfa5b12414b5988df6e30bbee826a19b83c` |
| `key` | `5f04274be3e7b80270102bb45812e85b6f535a428e7538d9ede68bb2dd9d9c582f972e7e20b84bdb6618e7187faead6ae83c98ff2dc9c10f0e6491ce807c4b19c9e39a912c951920c3781854bef4dcd2da83a5890187b903e7a1fbd52a36cd46cee4d47ab440ba4c5fe1fecdc6239a206ca838004c21f2ad0859c3df3500fe63` |
| `aad_len` | `1516` |
| `threefish.nonce` | `fc421ae1b7784b483255d48d353e07c3229239ea638c4fb8df39dfb1aa4fd9a4e31379460879d76668fd493b49c9f98be6fa80d74b730cda8c246ad31cdfc13b` |
| `threefish.ciphertext` | `bb2eaaa724293b6c33868f6e8cd81ae94ddba506b9091f2f0976e8556822cfa2b98d65bc12638acfc62b41072c` |
| `threefish.tag` | `35f7ec1369cb90319e7df60990d996ae` |
| `threefish.poly_key` | `d1327f2545385657f56033b66631fa185612a61925df41843ff04ebdbfd50330` |
| `threefish.keystream0` | `ef46cf87555c520f58a6ed1ce3af74c92bb4dd26d37c725f7a5687230d50efd6d1e845d07319f3efa244262926b81482b972c2ee4ff4f7beeaf72cb3f2e84056be74e4150c608ca7ad72c9afa160a38f4272157efd64ee8b00091526233a22f2edb07cf6c50bcd928854ad700965ac43904cf026921704760d82d749ad5b9480` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.21 v14 cascade over streaming written by 1.5.x (`cascade_nonce_scheme: 2`; STANDARD template: sha3_512, blake3, argon2, randomx). Not readable by 1.4.x.
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_cascade_stream_15x.enc`; password `spec-vector-password`; size 1722 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 14,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "6RsoQ1a++kDvnPsVmPOwrw==",
  "hash_config": {
   "sha3_512": {
    "rounds": 10000
   },
   "blake3": {
    "rounds": 10000
   }
  },
  "kdf_config": {
   "argon2": {
    "enabled": true,
    "time_cost": 3,
    "memory_cost": 65536,
    "parallelism": 4,
    "hash_len": 32,
    "type": 2,
    "rounds": 10
   },
   "randomx": {
    "enabled": true,
    "rounds": 10,
    "mode": "light",
    "height": 1,
    "hash_len": 32
   }
  }
 },
 "hashes": {},
 "encryption": {
  "cascade": true,
  "cipher_chain": [
   "aes-256-gcm",
   "chacha20-poly1305"
  ],
  "hkdf_hash": "sha256",
  "cascade_salt": "MGY+JHxpy8l81WOmJyW/ivQ/BwwDaXf2vsoiBBK2b/g=",
  "layer_info": [
   {
    "cipher": "aes-256-gcm",
    "key_size": 32,
    "tag_size": 16
   },
   {
    "cipher": "chacha20-poly1305",
    "key_size": 32,
    "tag_size": 16
   }
  ],
  "total_overhead": 32,
  "pq_security_bits": 128
 },
 "aead_binding": true,
 "streaming": {
  "enabled": true,
  "chunk_size": 1024,
  "chunk_count": 1,
  "nonce_prefix": "yZqQ/dCcB1ZVnL45ze/q/Q==",
  "cascade_nonce_scheme": 2
 },
 "xor_mode": "independent"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiNlJzb1ExYSsra0R2blBzVm1QT3dydz09IiwgImhhc2hfY29uZmlnIjogeyJzaGE1MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhMjU2IjogeyJyb3VuZHMiOiAwfSwgInNoYTNfMjU2IjogeyJyb3VuZHMiOiAwfSwgInNoYTNfNTEyIjogeyJyb3VuZHMiOiAxMDAwMH0sICJibGFrZTJiIjogeyJyb3VuZHMiOiAwfSwgImJsYWtlMyI6IHsicm91bmRzIjogMTAwMDB9LCAic2hha2UyNTYiOiB7InJvdW5kcyI6IDB9fSwgImtkZl9jb25maWciOiB7InNjcnlwdCI6IHsiZW5hYmxlZCI6IGZhbHNlfSwgImFyZ29uMiI6IHsiZW5hYmxlZCI6IHRydWUsICJ0aW1lX2Nvc3QiOiAzLCAibWVtb3J5X2Nvc3QiOiA2NTUzNiwgInBhcmFsbGVsaXNtIjogNCwgImhhc2hfbGVuIjogMzIsICJ0eXBlIjogMiwgInJvdW5kcyI6IDEwfSwgInJhbmRvbXgiOiB7ImVuYWJsZWQiOiB0cnVlLCAicm91bmRzIjogMTAsICJtb2RlIjogImxpZ2h0IiwgImhlaWdodCI6IDEsICJoYXNoX2xlbiI6IDMyfX19LCAiaGFzaGVzIjoge30sICJlbmNyeXB0aW9uIjogeyJjYXNjYWRlIjogdHJ1ZSwgImNpcGhlcl9jaGFpbiI6IFsiYWVzLTI1Ni1nY20iLCAiY2hhY2hhMjAtcG9seTEzMDUiXSwgImhrZGZfaGFzaCI6ICJzaGEyNTYiLCAiY2FzY2FkZV9zYWx0IjogIk1HWStKSHhweThsODFXT21KeVcvaXZRL0J3d0RhWGYydnNvaUJCSzJiL2c9IiwgImxheWVyX2luZm8iOiBbeyJjaXBoZXIiOiAiYWVzLTI1Ni1nY20iLCAia2V5X3NpemUiOiAzMiwgInRhZ19zaXplIjogMTZ9LCB7ImNpcGhlciI6ICJjaGFjaGEyMC1wb2x5MTMwNSIsICJrZXlfc2l6ZSI6IDMyLCAidGFnX3NpemUiOiAxNn1dLCAidG90YWxfb3ZlcmhlYWQiOiAzMiwgInBxX3NlY3VyaXR5X2JpdHMiOiAxMjh9LCAiYWVhZF9iaW5kaW5nIjogdHJ1ZSwgImVuY3J5cHRlZF9hdCI6ICIyMDI2LTA5LTE4VDA3OjM3OjU4WiIsICJzdHJlYW1pbmciOiB7ImVuYWJsZWQiOiB0cnVlLCAiY2h1bmtfc2l6ZSI6IDEwMjQsICJjaHVua19jb3VudCI6IDEsICJub25jZV9wcmVmaXgiOiAieVpxUS9kQ2NCMVpWbkw0NXplL3EvUT09IiwgImNhc2NhZGVfbm9uY2Vfc2NoZW1lIjogMn0sICJ4b3JfbW9kZSI6ICJpbmRlcGVuZGVudCJ9
```
This file has a single chunk, so the bare `cascade.layer0.*` / `cascade.layer1.*` labels below are the values of chunk index 0 (the renderer now labels streaming cascades `cascade.chunkN.…`, §13.39).

Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `e91b284356befa40ef9cfb1598f3b0af` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f726400000010e91b284356befa40ef9cfb1598f3b0af00000000` |
| `x` | `b4d79d31edb7e9b4852e74674dd62c50c149457ed793ded8050c4ae1c0bc87ce` |
| `cs.sha3_512` | `177ff0a5ede56b91c6eef2d6b9109c3d` |
| `cs.blake3` | `716a267bcb1a8d9dbb6db7fbf2bf5f5a` |
| `cs.argon2` | `5348b70c4ed4ea1a420b7cf902b6f410` |
| `cs.randomx` | `640ca2e9f135bad66abd26a1f72dbdf4` |
| `C0` | `b4d79d31edb7e9b4852e74674dd62c50c149457ed793ded8050c4ae1c0bc87ce` |
| `C.sha3_512` | `b3a022b87d61fa5a5643d6d3ee0d489241a01b688a2bcca479e8894521bf102f` |
| `C.blake3` | `10752b668e3189faea761e86ce054aaf2be22ec58b4e93f64fb79b1ed4214547` |
| `C.argon2` | `9b41ba225a295988a7f2ecfa7082d1c755d5e961b737789a6c39b99d4a45cd66` |
| `C.randomx` | `bb9be961a38c8b7ee096623a72f4333210d2089aac533cd6ae46d0afe24b24ae` |
| `K` | `37d8c7ace74248e27e7f32f26fa8cc98ee0c9128cd92c5c6f12c31889d2c3b6e` |
| `key` | `37d8c7ace74248e27e7f32f26fa8cc98ee0c9128cd92c5c6f12c31889d2c3b6e` |
| `aad_len` | `1568` |
| `stream.nonce0` | `eaf1a613055521db2d73b715` |
| `stream.aad0` | `65794a6d62334a7459585266646d567963326c7662694936494445304c4341696257396b5a53493649434a7a655731745a58527961574d694c4341695a47567961585a6864476c76626c396a6232356d615763694f694237496e4e68624851694f6941694e6c4a7a623145785953737261305232626c427a566d315154336479647a303949697767496d686863326866593239755a6d6c6e496a6f6765794a7a614745314d5449694f694237496e4a766457356b63794936494442394c434169633268684d6a5532496a6f6765794a79623356755a484d694f69417766537767496e4e6f59544e664d6a5532496a6f6765794a79623356755a484d694f69417766537767496e4e6f59544e664e544579496a6f6765794a79623356755a484d694f6941784d4441774d48307349434a69624746725a544a69496a6f6765794a79623356755a484d694f69417766537767496d4a735957746c4d79493649487369636d3931626d527a496a6f674d5441774d4442394c43416963326868613255794e5459694f694237496e4a766457356b637949364944423966537767496d746b5a6c396a6232356d615763694f694237496e4e6a636e6c7764434936494873695a573568596d786c5a43493649475a6862484e6c66537767496d46795a3239754d694936494873695a573568596d786c5a434936494852796457557349434a306157316c58324e76633351694f69417a4c4341696257567462334a3558324e76633351694f6941324e54557a4e697767496e4268636d46736247567361584e74496a6f674e437767496d68686332686662475675496a6f674d7a497349434a306558426c496a6f674d697767496e4a766457356b637949364944457766537767496e4a68626d5276625867694f694237496d567559574a735a5751694f694230636e566c4c434169636d3931626d527a496a6f674d54417349434a746232526c496a6f67496d78705a32683049697767496d686c6157646f644349364944457349434a6f59584e6f5832786c6269493649444d79665831394c4341696147467a6147567a496a6f676533307349434a6c626d4e796558423061573975496a6f6765794a6a59584e6a5957526c496a6f6764484a315a537767496d4e706347686c636c396a6147467062694936494673695957567a4c5449314e69316e593230694c43416959326868593268684d6a4174634739736554457a4d44556958537767496d68725a475a666147467a6143493649434a7a614745794e5459694c4341695932467a5932466b5a56397a59577830496a6f67496b31485753744b53486877655468734f4446585432314b6556637661585a524c304a336430526857475979646e4e7661554a43537a4a694c32633949697767496d78686557567958326c755a6d38694f69426265794a6a6158426f5a5849694f6941695957567a4c5449314e69316e593230694c4341696132563558334e70656d55694f69417a4d697767496e52685a31397a6158706c496a6f674d545a394c434237496d4e706347686c6369493649434a6a6147466a614745794d433177623278354d544d774e53497349434a725a586c6663326c365a53493649444d794c4341696447466e58334e70656d55694f6941784e6e31644c434169644739305957786662335a6c636d686c595751694f69417a4d697767496e427858334e6c593356796158523558324a7064484d694f6941784d6a68394c434169595756685a4639696157356b6157356e496a6f6764484a315a537767496d567559334a356348526c5a46396864434936494349794d4449324c5441354c544534564441334f6a4d334f6a55345769497349434a7a64484a6c59573170626d63694f694237496d567559574a735a5751694f694230636e566c4c43416959326831626d746663326c365a534936494445774d6a517349434a6a614856756131396a62335675644349364944457349434a756232356a5a563977636d566d615867694f694169655670785553396b51324e434d567057626b77304e58706c4c3345765554303949697767496d4e6863324e685a475666626d39755932566663324e6f5a57316c496a6f674d6e307349434a3462334a666257396b5a53493649434a70626d526c634756755a47567564434a393a000000003a00000001` |
| `stream.cascade_scheme` | `1.5.x scheme 2` |
| `cascade.layer0.key` | `94d8b9186f434804bb76f641945a1e274ecc9774c3fc607a0ddf5af149900ff5` |
| `cascade.layer0.salt` | `d2bad51afcefe50969db7bb9da209fff9b142bc1fd348f59bd86f03da6525505` |
| `cascade.layer1.key` | `89f5bdd88c33e8f635b0e1d1364f75cdd8882defce7364069e4a49ce2a71695f` |
| `cascade.layer1.salt` | `07d9a3ad2a401460de254425b1b845286e3d57ef4b5655741c965f2d6ec401a7` |
| `stream.hmac_key` | `1e38a9f0b5ef15287f113bce6d1c6bade62000ebdee2fafe115d772ee6c6fccd` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.22 envelope file unlocked through its passphrase recovery slot (passphrase `golden fixture recovery passphrase`)
File: `openssl_encrypt/unittests/testfiles/format_spec/corpus/recovery_slots/passphrase.enc`; password `(not used)`; size 1421 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 10,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "tyaGTV6qbctTX/T6nCVTKw==",
  "hash_config": {
   "sha256": {
    "rounds": 100
   }
  },
  "kdf_config": {}
 },
 "hashes": {
  "original_hash": "3d8127ae56575d6b8f3687d16bae4059f50266978daec1ccc16015b57886ec88"
 },
 "encryption": {
  "cascade": false,
  "algorithm": "aes-gcm",
  "encryption_data": "aes-gcm",
  "pq_security_bits": 128,
  "wrapped_dek": "dTpnkr105KTI6owA9kuT2cEXEcbWZxUgnumrDVvF7Xzua2CHSmqFR7/EgwV2niz0dns9YYd8D/N+1YWJ",
  "dek_slots": [
   {
    "id": "passphrase-0",
    "type": "passphrase",
    "wrap": "jeEFwujD+RaeCB4iOPwOI8qjsx8pZlpXRPyBQ4ObngWO4oyMIR3npxh+Z9UoKs2RKxgPVASo39x5GCXy",
    "params": {
     "salt": "D0tp4OL0suxggnwOmtuYvQ==",
     "argon2": {
      "time_cost": 1,
      "memory_cost": 8192,
      "parallelism": 1
     }
    }
   }
  ],
  "dek_slots_mac": "Zi6qzNxvmH1NiNlX947vLqODlcTn6jbmpLlYYooQq5c="
 },
 "aead_binding": true
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDEwLCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAidHlhR1RWNnFiY3RUWC9UNm5DVlRLdz09IiwgImhhc2hfY29uZmlnIjogeyJzaGEyNTYiOiB7InJvdW5kcyI6IDEwMH0sICJzaGE1MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yNTYiOiB7InJvdW5kcyI6IDB9LCAic2hhM181MTIiOiB7InJvdW5kcyI6IDB9LCAiYmxha2UyYiI6IHsicm91bmRzIjogMH19LCAia2RmX2NvbmZpZyI6IHt9fSwgImhhc2hlcyI6IHsib3JpZ2luYWxfaGFzaCI6ICIzZDgxMjdhZTU2NTc1ZDZiOGYzNjg3ZDE2YmFlNDA1OWY1MDI2Njk3OGRhZWMxY2NjMTYwMTViNTc4ODZlYzg4In0sICJlbmNyeXB0aW9uIjogeyJjYXNjYWRlIjogZmFsc2UsICJhbGdvcml0aG0iOiAiYWVzLWdjbSIsICJlbmNyeXB0aW9uX2RhdGEiOiAiYWVzLWdjbSIsICJwcV9zZWN1cml0eV9iaXRzIjogMTI4LCAid3JhcHBlZF9kZWsiOiAiZFRwbmtyMTA1S1RJNm93QTlrdVQyY0VYRWNiV1p4VWdudW1yRFZ2RjdYenVhMkNIU21xRlI3L0Vnd1Yybml6MGRuczlZWWQ4RC9OKzFZV0oiLCAiZGVrX3Nsb3RzIjogW3siaWQiOiAicGFzc3BocmFzZS0wIiwgInR5cGUiOiAicGFzc3BocmFzZSIsICJ3cmFwIjogImplRUZ3dWpEK1JhZUNCNGlPUHdPSThxanN4OHBabHBYUlB5QlE0T2JuZ1dPNG95TUlSM25weGgrWjlVb0tzMlJLeGdQVkFTbzM5eDVHQ1h5IiwgInBhcmFtcyI6IHsic2FsdCI6ICJEMHRwNE9MMHN1eGdnbndPbXR1WXZRPT0iLCAiYXJnb24yIjogeyJ0aW1lX2Nvc3QiOiAxLCAibWVtb3J5X2Nvc3QiOiA4MTkyLCAicGFyYWxsZWxpc20iOiAxfX19XSwgImRla19zbG90c19tYWMiOiAiWmk2cXpOeHZtSDFOaU5sWDk0N3ZMcU9EbGNUbjZqYm1wTGxZWW9vUXE1Yz0ifSwgImFlYWRfYmluZGluZyI6IHRydWUsICJlbmNyeXB0ZWRfYXQiOiAiMjAyNi0wNi0yNVQxNDozMTowNFoifQ==
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `slot.kek` | `4b1e0611ae7c8113f20dce679aa6d63d4e011762e59d945aac446f32bd48fda1` |
| `slot.wrap_key` | `e56b79307c6007155975239c5909ddbd51261fb62215691cb619a556f969c6ac` |
| `envelope.dek` | `f1a04a495637da915c2fd3e409784395ff614a49e9f5ef916c36ebff2fc3c2ed` |
| `aad_len` | `296` |

### 13.23 envelope file unlocked through its recovery-code slot (code `AAAAABBBBBCCCCCDDDDDEEEEEFFFFFGGGGGHHHHHIIIIIJJJJJKK`)
File: `openssl_encrypt/unittests/testfiles/format_spec/corpus/recovery_slots/recovery_code.enc`; password `(not used)`; size 1337 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 10,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "GZ3NtS4IwgrHSnGSEd4cHg==",
  "hash_config": {
   "sha256": {
    "rounds": 100
   }
  },
  "kdf_config": {}
 },
 "hashes": {
  "original_hash": "3d8127ae56575d6b8f3687d16bae4059f50266978daec1ccc16015b57886ec88"
 },
 "encryption": {
  "cascade": false,
  "algorithm": "aes-gcm",
  "encryption_data": "aes-gcm",
  "pq_security_bits": 128,
  "wrapped_dek": "wKKMQ8tV5HxCvdPbAFowNio6ctwEB/g9bLsGhrNPTkrk3ZS0TK3okVIIQzZKNj0E9hCOpSGFUPLE6pg3",
  "dek_slots": [
   {
    "id": "recovery_code-0",
    "type": "recovery_code",
    "wrap": "WuknDeXOy3D+tfcjunLQ3llSHS0O4onTkrijwO0r/74xKA8mqViICgOZg7CdFQWmGiuPE/AGuQsv11o/",
    "params": {
     "salt": "5DuY5tkUo3B/Bf3sLLcWFw=="
    }
   }
  ],
  "dek_slots_mac": "l0iy+iDCodMTgJluhjFn/RC40mHQ8e3znHGYXE9/FAk="
 },
 "aead_binding": true
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDEwLCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiR1ozTnRTNEl3Z3JIU25HU0VkNGNIZz09IiwgImhhc2hfY29uZmlnIjogeyJzaGEyNTYiOiB7InJvdW5kcyI6IDEwMH0sICJzaGE1MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yNTYiOiB7InJvdW5kcyI6IDB9LCAic2hhM181MTIiOiB7InJvdW5kcyI6IDB9LCAiYmxha2UyYiI6IHsicm91bmRzIjogMH19LCAia2RmX2NvbmZpZyI6IHt9fSwgImhhc2hlcyI6IHsib3JpZ2luYWxfaGFzaCI6ICIzZDgxMjdhZTU2NTc1ZDZiOGYzNjg3ZDE2YmFlNDA1OWY1MDI2Njk3OGRhZWMxY2NjMTYwMTViNTc4ODZlYzg4In0sICJlbmNyeXB0aW9uIjogeyJjYXNjYWRlIjogZmFsc2UsICJhbGdvcml0aG0iOiAiYWVzLWdjbSIsICJlbmNyeXB0aW9uX2RhdGEiOiAiYWVzLWdjbSIsICJwcV9zZWN1cml0eV9iaXRzIjogMTI4LCAid3JhcHBlZF9kZWsiOiAid0tLTVE4dFY1SHhDdmRQYkFGb3dOaW82Y3R3RUIvZzliTHNHaHJOUFRrcmszWlMwVEszb2tWSUlRelpLTmowRTloQ09wU0dGVVBMRTZwZzMiLCAiZGVrX3Nsb3RzIjogW3siaWQiOiAicmVjb3ZlcnlfY29kZS0wIiwgInR5cGUiOiAicmVjb3ZlcnlfY29kZSIsICJ3cmFwIjogIld1a25EZVhPeTNEK3RmY2p1bkxRM2xsU0hTME80b25Ua3JpandPMHIvNzR4S0E4bXFWaUlDZ09aZzdDZEZRV21HaXVQRS9BR3VRc3YxMW8vIiwgInBhcmFtcyI6IHsic2FsdCI6ICI1RHVZNXRrVW8zQi9CZjNzTExjV0Z3PT0ifX1dLCAiZGVrX3Nsb3RzX21hYyI6ICJsMGl5K2lEQ29kTVRnSmx1aGpGbi9SQzQwbUhROGUzem5IR1lYRTkvRkFrPSJ9LCAiYWVhZF9iaW5kaW5nIjogdHJ1ZSwgImVuY3J5cHRlZF9hdCI6ICIyMDI2LTA2LTI1VDE0OjMxOjAzWiJ9
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `slot.kek` | `0f3850bff267ea2bcb742a8512b7b99149d5112373615c89af79c57df53a8283` |
| `slot.wrap_key` | `61cdf39ec405eed0a6975c190a3b7827a0542a2c9dae4500650fb7c7e730b2cf` |
| `envelope.dek` | `84db87008927b4356c86189f1279d749bdb67f242af8f55622fb3f82ffc7180b` |
| `aad_len` | `296` |

### 13.24 v14 PQC hybrid (ml-kem-768-hybrid, aes-gcm): KEM transcript binding
File: `openssl_encrypt/unittests/testfiles/format_spec/corpus/format_versions/v14_pqc.enc`; password `fixture-corpus-password-2026`; size 8754 bytes.
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `f05cc263dd9f0baf7006935680e6a2e2` |
| `seed_tlv` | `0000001c666978747572652d636f727075732d70617373776f72642d3230323600000010f05cc263dd9f0baf7006935680e6a2e200000000` |
| `x` | `1debe455402b02471a4b0d48877a9459e3b1bf11e9ea5c55cd5b1cf6b137af43` |
| `C0` | `1debe455402b02471a4b0d48877a9459e3b1bf11e9ea5c55cd5b1cf6b137af43` |
| `K` | `b6588b9dfb2a8c514ccb5efd41d5c86b71cf4b3d2c5e0782ac5b5f3066b5e9fd` |
| `key` | `e389164856ad45a6591d07a3a33a3fb16d54eab095be369bb5bb177baf6d54b9` |
| `pqc.private_key_len` | `2400` |
| `pqc.shared_secret` | `28e22b51dbc3b0a9e5b42a173400bbd7314323c7792f4e8452697a91ec2612f3` |
| `pqc.kem_info` | `6f70656e73736c5f656e63727970742e6b656d2e7631347c4d4c2d4b454d2d3736387c6165732d67636d7c63743d15cca6c1b20304006bc707d4b12901fb8ed1b26bef87852dd0b77c9be1b42102` |
| `pqc.data_key` | `028e8eef665ae16a13b63832309656a1e416856f59dcc94efc13dbfbc609d463` |

Plaintext (57 bytes): `b'openssl_encrypt format-version fixture corpus 2026-07-10\n'`; SHA-256 `eea74adbd2d3bae16de2c35ff48c714c303dd0dcc5095beadb450cd6b8805fa4`.

### 13.25 v13 PQC hybrid: HKDF KEM key (no retry needed)
File: `openssl_encrypt/unittests/testfiles/format_spec/corpus/format_versions/v13_pqc_hkdf.enc`; password `fixture-corpus-password-2026`; size 8754 bytes.
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `4af9e66e4d02ad399871aee68c64bfcd` |
| `x` | `af62507a6aff0b5ea28dc817cb7fe47419d4a6ec8e60f1405ee11f5bb006b5ae` |
| `C0` | `af62507a6aff0b5ea28dc817cb7fe47419d4a6ec8e60f1405ee11f5bb006b5ae` |
| `K` | `ce39a65dcfdafba29b4d7ba69a73d59fac6722bcc1db1823234d7943cfd8abde` |
| `key` | `0eebda153d4877b20a5a73a3768a4d9a0ee483d412b2af362620bebf3a4e5a9a` |
| `pqc.private_key_len` | `2400` |
| `pqc.shared_secret` | `f789090793fddab317580bfd3af3163f40c73a5769679ff44745f6a2bf778490` |
| `pqc.data_key` | `b09144db0286d16524c1877c60b0b09e9b46293d2ae4b991eefda55569c859c0` |

Plaintext (57 bytes): `b'openssl_encrypt format-version fixture corpus 2026-07-10\n'`; SHA-256 `eea74adbd2d3bae16de2c35ff48c714c303dd0dcc5095beadb450cd6b8805fa4`.

### 13.26 v13 PQC hybrid written before 1.4.8: bare-SHA256 retry
File: `openssl_encrypt/unittests/testfiles/format_spec/corpus/format_versions/v13_pqc_legacy_kdf.enc`; password `fixture-corpus-password-2026`; size 8754 bytes.
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `1478c097bd3d187ac8c907838c1eb3e6` |
| `x` | `042e30288f960fa29adefd649481845dd1e4bee21dd01541039f6b9c9f6c0e82` |
| `C0` | `042e30288f960fa29adefd649481845dd1e4bee21dd01541039f6b9c9f6c0e82` |
| `K` | `da3347b1dbf8371a2919f181c000a9dba726d3f88bcfabc22498cd29ee2aebaa` |
| `key` | `6b9ab67195e29857e0a5f2efce26ab7f50503024f77d6316e76e6f703790b5a4` |
| `pqc.private_key_len` | `2400` |
| `pqc.shared_secret` | `6c4b34adc21f855ae294d613449d5995e8be8234c1f9d39787eff75ad063475d` |
| `pqc.data_key` | `c9a8d5ec70c9e9929a77a845dbc59e9ffff65a3198ff86572ca94ebc467d7dab` |
| `pqc.data_key_legacy_retry` | `73b3a7a74b096576d09710940bdeaf1850f326921306d14b1f4dcc632ec3f0f8` |

Plaintext (57 bytes): `b'openssl_encrypt format-version fixture corpus 2026-07-10\n'`; SHA-256 `eea74adbd2d3bae16de2c35ff48c714c303dd0dcc5095beadb450cd6b8805fa4`.

### 13.27 Primitive known answers

- RandomX: `RandomX(key = b"test key 000")(b"This is a test")` = `639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f` (official v1.1.10 vector).
- XChaCha20-Poly1305 and HChaCha20: the vectors of draft-irtf-cfrg-xchacha-03 §2.2.1 and Appendix A.3 apply unchanged.
- Threefish-512 / -1024 zero-vector block and AEAD known answers: §7.1.3.
- The PQC vectors 13.24–13.26 and 13.34 need liboqs (`oqs`) for ML-KEM decapsulation; the private key is the one embedded in each file. 13.44 and 13.45 use the key files next to the vectors (`recipient_kem_private.bin`, `sender_sig_public.bin`; test-only identities whose passphrases are in the test suite). 13.45 verifies its signature with liboqs `Dilithium3` (§9.2).
- Hash-function known answers for the sequential buffer rule can be checked without any fixture: with `buf` = the 36 bytes `password || salt` of §13.28, `SHA512(buf)[0:36]` is the buffer after round 1.

### 13.28 v13 sequential, sha512×2, no KDF: a 64-byte digest into a 36-byte buffer (A-1)
File: `openssl_encrypt/unittests/testfiles/format_spec/v13_seq_sha512_nokdf.enc`; password `spec-vector-password`; size 549 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 13,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "vET3aF/Bv1DZ4cx+IJYTUA==",
  "hash_config": {
   "sha512": {
    "rounds": 2
   }
  },
  "kdf_config": {}
 },
 "hashes": {},
 "encryption": {
  "algorithm": "aes-gcm",
  "encryption_data": "aes-gcm"
 },
 "aead_binding": true,
 "xor_mode": "sequential"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDEzLCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAidkVUM2FGL0J2MURaNGN4K0lKWVRVQT09IiwgImhhc2hfY29uZmlnIjogeyJzaGE1MTIiOiB7InJvdW5kcyI6IDJ9fSwgImtkZl9jb25maWciOiB7fX0sICJoYXNoZXMiOiB7fSwgImVuY3J5cHRpb24iOiB7ImFsZ29yaXRobSI6ICJhZXMtZ2NtIiwgImVuY3J5cHRpb25fZGF0YSI6ICJhZXMtZ2NtIn0sICJhZWFkX2JpbmRpbmciOiB0cnVlLCAieG9yX21vZGUiOiAic2VxdWVudGlhbCIsICJlbmNyeXB0ZWRfYXQiOiAiMjAyNi0wOS0xOFQxMTozMjo1MFoifQ==
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `bc44f7685fc1bf50d9e1cc7e20961350` |
| `acc0` | `02e23f067b956402c742f21f1d7008cc75e5524fa84b129fadeaf7130cf45d80` |
| `acc.sha512` | `2023071277a69d2d7af65988f2a02fc66e0a5c36cef1538b907b15d87790075f` |
| `K` | `22c138140c33f92fbdb4ab97efd0270a1bef0e7966ba41143d91e2cb7b645adf` |
| `key` | `0715e42af97b0a178c3507cd800da1cf82d0cfe0e55ad1afb3b1ffbca6a9b394` |
| `aad_len` | `448` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.29 v13 sequential, sha512/sha3_256/blake2b/shake256 ×2, no KDF: mixed digest lengths and keyed-stage round keys
File: `openssl_encrypt/unittests/testfiles/format_spec/v13_seq_allhash_nokdf.enc`; password `spec-vector-password`; size 653 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 13,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "BzGIjvbFusDBd+mjvlSIyw==",
  "hash_config": {
   "sha512": {
    "rounds": 2
   },
   "sha3_256": {
    "rounds": 2
   },
   "blake2b": {
    "rounds": 2
   },
   "shake256": {
    "rounds": 2
   }
  },
  "kdf_config": {}
 },
 "hashes": {},
 "encryption": {
  "algorithm": "aes-gcm",
  "encryption_data": "aes-gcm"
 },
 "aead_binding": true,
 "xor_mode": "sequential"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDEzLCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiQnpHSWp2YkZ1c0RCZCttanZsU0l5dz09IiwgImhhc2hfY29uZmlnIjogeyJzaGE1MTIiOiB7InJvdW5kcyI6IDJ9LCAic2hhM18yNTYiOiB7InJvdW5kcyI6IDJ9LCAiYmxha2UyYiI6IHsicm91bmRzIjogMn0sICJzaGFrZTI1NiI6IHsicm91bmRzIjogMn19LCAia2RmX2NvbmZpZyI6IHt9fSwgImhhc2hlcyI6IHt9LCAiZW5jcnlwdGlvbiI6IHsiYWxnb3JpdGhtIjogImFlcy1nY20iLCAiZW5jcnlwdGlvbl9kYXRhIjogImFlcy1nY20ifSwgImFlYWRfYmluZGluZyI6IHRydWUsICJ4b3JfbW9kZSI6ICJzZXF1ZW50aWFsIiwgImVuY3J5cHRlZF9hdCI6ICIyMDI2LTA5LTE4VDExOjMyOjUwWiJ9
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `0731888ef6c5bac0c177e9a3be5488cb` |
| `acc0` | `e937816abcf101fae6bc8f927731e9495b1b0450cac0643173921a9062a455ec` |
| `acc.sha512` | `5bb308529d4fbe741bc40220739d64ea675fae6f32ec9277fb8d6cfed10379e3` |
| `acc.sha3_256` | `d05796fec24b75b64e2565238e60dac89a337c21539264e53596cc7f7107f6ba` |
| `acc.blake2b` | `f82c51bd49bdf5c0b01353344c48f08d68d4346a094de3c639e673c8f1cef3d1` |
| `acc.shake256` | `f159a7abe183ec5f39f9d85dbf6573eacae7390a7a2590da6cc196f74fba16e4` |
| `K` | `6ba6e9d04bcbd3a73ab763f879e1d40c0444db7ed8d6e1bfe8ae5f2e7cd43f80` |
| `key` | `24702e22b64ea740eb6ef682b41ff5facd3904e63ac4426a301563e0e2e426d9` |
| `aad_len` | `552` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.30 v10 sequential, sha512×2, no KDF: the Appendix A.4 cancellation
File: `openssl_encrypt/unittests/testfiles/format_spec/v10_seq_sha512_nokdf.enc`; password `spec-vector-password`; size 569 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 10,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "CfIQHRb5TigqoAk0QKxCIA==",
  "hash_config": {
   "sha512": {
    "rounds": 2
   }
  },
  "kdf_config": {}
 },
 "hashes": {},
 "encryption": {
  "cascade": false,
  "algorithm": "aes-gcm",
  "encryption_data": "aes-gcm",
  "pq_security_bits": 128
 },
 "aead_binding": true
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDEwLCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiQ2ZJUUhSYjVUaWdxb0FrMFFLeENJQT09IiwgImhhc2hfY29uZmlnIjogeyJzaGE1MTIiOiB7InJvdW5kcyI6IDJ9fSwgImtkZl9jb25maWciOiB7fX0sICJoYXNoZXMiOiB7fSwgImVuY3J5cHRpb24iOiB7ImNhc2NhZGUiOiBmYWxzZSwgImFsZ29yaXRobSI6ICJhZXMtZ2NtIiwgImVuY3J5cHRpb25fZGF0YSI6ICJhZXMtZ2NtIiwgInBxX3NlY3VyaXR5X2JpdHMiOiAxMjh9LCAiYWVhZF9iaW5kaW5nIjogdHJ1ZSwgImVuY3J5cHRlZF9hdCI6ICIyMDI2LTA5LTE4VDExOjMyOjUxWiJ9
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `09f2101d16f94e282aa0093440ac4220` |
| `acc0` | `16295ae88cb47d66bcda29bbb3d175484edaab450e52407a7a8fee41df230062` |
| `acc.sha512` | `af1f9ec0dc16dc563c594eb6930b7103d65b7acfc459cfb4b00474715e07e67b` |
| `K` | `16295ae88cb47d66bcda29bbb3d175484edaab450e52407a7a8fee41df230062` |
| `key` | `9c51a5d3b156603c6c64c04e17bd5bea661a18c3617319af616e3ccd88f9b719` |
| `aad_len` | `468` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.31 v13 sequential, no KDF, Fernet: the standard-Base64 text is the key (A-2)
File: `openssl_encrypt/unittests/testfiles/format_spec/v13_seq_nokdf_fernet.enc`; password `spec-vector-password`; size 717 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 13,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "QB2L1MwcRl40uXsj6i3yYg==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {}
 },
 "hashes": {
  "encrypted_hash": "878f4407c42bab67133423fa2d2d44bfe1bed97e5d7513b96c9bebf001a5cef7"
 },
 "encryption": {
  "algorithm": "fernet",
  "encryption_data": "aes-gcm"
 },
 "xor_mode": "sequential"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDEzLCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiUUIyTDFNd2NSbDQwdVhzajZpM3lZZz09IiwgImhhc2hfY29uZmlnIjogeyJzaGEyNTYiOiB7InJvdW5kcyI6IDJ9fSwgImtkZl9jb25maWciOiB7fX0sICJoYXNoZXMiOiB7ImVuY3J5cHRlZF9oYXNoIjogIjg3OGY0NDA3YzQyYmFiNjcxMzM0MjNmYTJkMmQ0NGJmZTFiZWQ5N2U1ZDc1MTNiOTZjOWJlYmYwMDFhNWNlZjcifSwgImVuY3J5cHRpb24iOiB7ImFsZ29yaXRobSI6ICJmZXJuZXQiLCAiZW5jcnlwdGlvbl9kYXRhIjogImFlcy1nY20ifSwgInhvcl9tb2RlIjogInNlcXVlbnRpYWwiLCAiZW5jcnlwdGVkX2F0IjogIjIwMjYtMDktMThUMTE6MzI6NTBaIn0=
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `401d8bd4cc1c465e34b97b23ea2df262` |
| `acc0` | `2b510e1f4c98420a4cc0a5d07e97234b74cb30936be7c82209a9c3788b843b3c` |
| `acc.sha256` | `e16e337f633428c459296dacf152769d34c7d2c718a0786e57977d7537720e81` |
| `K` | `ca3f3d602fac6ace15e9c87c8fc555d6400ce2547347b04c5e3ebe0dbcf635bd` |
| `key` | `6f636d74736762586d47545a5247656d723168373849424a6d505a4d48713838513462347a346e78664a673d` |
| `aad_len` | `None` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.32 v13 sequential, no KDF, Threefish-512: the 44-byte text is the HKDF input (A-2)
File: `openssl_encrypt/unittests/testfiles/format_spec/v13_seq_nokdf_threefish512.enc`; password `spec-vector-password`; size 581 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 13,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "a/UunBtaeBEIIK3+ehG+4w==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {}
 },
 "hashes": {},
 "encryption": {
  "algorithm": "threefish-512",
  "encryption_data": "aes-gcm"
 },
 "aead_binding": true,
 "xor_mode": "sequential"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDEzLCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiYS9VdW5CdGFlQkVJSUszK2VoRys0dz09IiwgImhhc2hfY29uZmlnIjogeyJzaGEyNTYiOiB7InJvdW5kcyI6IDJ9fSwgImtkZl9jb25maWciOiB7fX0sICJoYXNoZXMiOiB7fSwgImVuY3J5cHRpb24iOiB7ImFsZ29yaXRobSI6ICJ0aHJlZWZpc2gtNTEyIiwgImVuY3J5cHRpb25fZGF0YSI6ICJhZXMtZ2NtIn0sICJhZWFkX2JpbmRpbmciOiB0cnVlLCAieG9yX21vZGUiOiAic2VxdWVudGlhbCIsICJlbmNyeXB0ZWRfYXQiOiAiMjAyNi0wOS0xOFQxMTozMjo1MFoifQ==
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `6bf52e9c1b5a78110820adfe7a11bee3` |
| `acc0` | `e0d78ec4524dabb6b7d2f9b78fa6eee8b522f15a3949364e11b0c6a3163d33925f388a7b6eec1d5e029438f07926762526ca0e83800f6c52256c410d763334fc` |
| `acc.sha256` | `51d28a6ffc012fa5b008920b73c3e774d91a47061f96e3c4d33b0410b441a1d3a8ee88fc6ec45e2ab7da812dd38dc13736cba2612607a04fb6b0c90ed5998baf` |
| `K` | `b10504abae4c841307da6bbcfc65099c6c38b65c26dfd58ac28bc2b3a27c9241f7d6028700284374b54eb9ddaaabb7121001ace2a608cc1d93dc8803a3aabf53` |
| `key` | `0f7a7da59f61f3239df8921a79ce67752ad8e1ad2a39391bcc7bf7b05875eca37df03a06ff19cfda75bc92a62587d5e37ff1a274bea54f553df33c0370c214fe` |
| `aad_len` | `456` |
| `threefish.nonce` | `8ead154a4172a760135da1c86276fea06ae037ccef2a8e3853634964205d3121` |
| `threefish.ciphertext` | `7f86e7c370f7b140e1bbb69d2c6adda7f4c4e9e80317449ef205f6d879bf150decf846882f8a2adb42361f504f` |
| `threefish.tag` | `757c8d00e79ddd4892b7ed0b6e120e04` |
| `threefish.poly_key` | `04f405367e9ceff055bb08fe021566738cbf06295cf52b6ef1a2dfe176e60e98` |
| `threefish.keystream0` | `2bee82e30182d8238a9bd4ef431db38792ab91c8696229ee812599ae1ccd3579849d66e44ef053fb2659787e45c6d4cd3f5538eccecce99a529797215e937b84` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.33 v13 sequential, no KDF, cascade: the 44-byte text is the cascade master key (A-2)
File: `openssl_encrypt/unittests/testfiles/format_spec/v13_seq_nokdf_cascade.enc`; password `spec-vector-password`; size 973 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 13,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "T4JsjOQe8yTXMc5gJ6BLRA==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {}
 },
 "hashes": {},
 "encryption": {
  "cascade": true,
  "cipher_chain": [
   "aes-256-gcm",
   "chacha20-poly1305"
  ],
  "hkdf_hash": "sha256",
  "cascade_salt": "Bc7uRM6CPIC8IunO7Bgb8p1RHh3UPJEbgjHc+Wz/l1U=",
  "layer_info": [
   {
    "cipher": "aes-256-gcm",
    "key_size": 32,
    "tag_size": 16
   },
   {
    "cipher": "chacha20-poly1305",
    "key_size": 32,
    "tag_size": 16
   }
  ],
  "total_overhead": 32,
  "pq_security_bits": 128
 },
 "aead_binding": true,
 "xor_mode": "sequential"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDEzLCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiVDRKc2pPUWU4eVRYTWM1Z0o2QkxSQT09IiwgImhhc2hfY29uZmlnIjogeyJzaGEyNTYiOiB7InJvdW5kcyI6IDJ9fSwgImtkZl9jb25maWciOiB7fX0sICJoYXNoZXMiOiB7fSwgImVuY3J5cHRpb24iOiB7ImNhc2NhZGUiOiB0cnVlLCAiY2lwaGVyX2NoYWluIjogWyJhZXMtMjU2LWdjbSIsICJjaGFjaGEyMC1wb2x5MTMwNSJdLCAiaGtkZl9oYXNoIjogInNoYTI1NiIsICJjYXNjYWRlX3NhbHQiOiAiQmM3dVJNNkNQSUM4SXVuTzdCZ2I4cDFSSGgzVVBKRWJnakhjK1d6L2wxVT0iLCAibGF5ZXJfaW5mbyI6IFt7ImNpcGhlciI6ICJhZXMtMjU2LWdjbSIsICJrZXlfc2l6ZSI6IDMyLCAidGFnX3NpemUiOiAxNn0sIHsiY2lwaGVyIjogImNoYWNoYTIwLXBvbHkxMzA1IiwgImtleV9zaXplIjogMzIsICJ0YWdfc2l6ZSI6IDE2fV0sICJ0b3RhbF9vdmVyaGVhZCI6IDMyLCAicHFfc2VjdXJpdHlfYml0cyI6IDEyOH0sICJhZWFkX2JpbmRpbmciOiB0cnVlLCAiZW5jcnlwdGVkX2F0IjogIjIwMjYtMDktMThUMTE6MzI6NTBaIiwgInhvcl9tb2RlIjogInNlcXVlbnRpYWwifQ==
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `4f826c8ce41ef324d731ce6027a04b44` |
| `acc0` | `6c2640afae4e06748d31b05a8c5a79768dc431956e182c3b7dc32c4d103311a3` |
| `acc.sha256` | `8c58641309bd581538705dd9ba1d53ecd73424aaa553162564137e89397ef40a` |
| `K` | `e07e24bca7f35e61b541ed8336472a9a5af0153fcb4b3a1e19d052c4294de5a9` |
| `key` | `2b4a536769502b2f612f6652713634434e64495a445849686564363567566a4a625535614253383563546b3d` |
| `aad_len` | `836` |
| `cascade.layer0.key` | `8e168e0c32e22d6262a241a5730a26ac2714a2e79576e80460ba4dc2d5dde1c2` |
| `cascade.layer0.salt` | `f54ada97216c9042cc765a85f809993d208be1630ff0b511d5cb3a248cd31475` |
| `cascade.layer1.key` | `d25ac48d02f0d9c08b1bd733e8f74be6de4080ebe73fb9458ab1883dab2df797` |
| `cascade.layer1.salt` | `e01ebe6e0207a71bec8874a9cf998d6b7972af86339b8af6eb08b0f865f04462` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.34 v13 sequential, no KDF, ML-KEM-768 hybrid: the 44-byte text keys the private-key wrap (A-2)
File: `openssl_encrypt/unittests/testfiles/format_spec/v13_seq_nokdf_pqc.enc`; password `spec-vector-password`; size 8589 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 13,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "4dozVjRk9wSqXsSrp4cp4w==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {}
 },
 "hashes": {},
 "encryption": {
  "algorithm": "ml-kem-768-hybrid",
  "encryption_data": "aes-gcm",
  "pqc_public_key": "<b64, 1184 bytes>",
  "pqc_private_key": "<b64, 2428 bytes>",
  "pqc_key_salt": "4K8fxvhhaFKG8j3v4bPWXQ==",
  "pqc_key_encrypted": true
 },
 "aead_binding": true,
 "xor_mode": "sequential"
}
```
Literal header: 7040 bytes of Base64 (embedded key material); take it from the file.

Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `e1da33563464f704aa5ec4aba78729e3` |
| `acc0` | `84d29b4da6c412676f436caf1f1f55ae6fd9b5f6bcd3e7ce73276788075ac0a4` |
| `acc.sha256` | `58908e185268537079a9118482ef9cd2d45e1bf92503fa756fcb9aa9b9021f98` |
| `K` | `dc421555f4ac411716ea7d2b9df0c97cbb87ae0f99d01dbb1cecfd21be58df3c` |
| `key` | `454935546f52514655794a62674d68622f776d594d41477437757a303061624d667632633779476f414e453d` |
| `pqc.private_key_len` | `2400` |
| `pqc.shared_secret` | `2ec6f88b9cc8d55bad5aaa9b69b88ca0eff4222185d7b349baa9e3c96061a6ec` |
| `pqc.data_key` | `5d3ba59986888bec8790c481e56d76e489420fe3ae88238961b03039afefee37` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.35 v14 independent, sha512/sha3_256/blake2b/shake256 ×2
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_indep_allhash.enc`; password `spec-vector-password`; size 657 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 14,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "MvXZgNxYA4icetIytL1geA==",
  "hash_config": {
   "sha512": {
    "rounds": 2
   },
   "sha3_256": {
    "rounds": 2
   },
   "blake2b": {
    "rounds": 2
   },
   "shake256": {
    "rounds": 2
   }
  },
  "kdf_config": {}
 },
 "hashes": {},
 "encryption": {
  "algorithm": "aes-gcm",
  "encryption_data": "aes-gcm"
 },
 "aead_binding": true,
 "xor_mode": "independent"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiTXZYWmdOeFlBNGljZXRJeXRMMWdlQT09IiwgImhhc2hfY29uZmlnIjogeyJzaGE1MTIiOiB7InJvdW5kcyI6IDJ9LCAic2hhM18yNTYiOiB7InJvdW5kcyI6IDJ9LCAiYmxha2UyYiI6IHsicm91bmRzIjogMn0sICJzaGFrZTI1NiI6IHsicm91bmRzIjogMn19LCAia2RmX2NvbmZpZyI6IHt9fSwgImhhc2hlcyI6IHt9LCAiZW5jcnlwdGlvbiI6IHsiYWxnb3JpdGhtIjogImFlcy1nY20iLCAiZW5jcnlwdGlvbl9kYXRhIjogImFlcy1nY20ifSwgImFlYWRfYmluZGluZyI6IHRydWUsICJ4b3JfbW9kZSI6ICJpbmRlcGVuZGVudCIsICJlbmNyeXB0ZWRfYXQiOiAiMjAyNi0wOS0xOFQxMTozMjo1MVoifQ==
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `32f5d980dc5803889c7ad232b4bd6078` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f72640000001032f5d980dc5803889c7ad232b4bd607800000000` |
| `x` | `ae0db842561e11946f690efe6bcc82fcf5ca4484c827ef601886b505007c1e5a` |
| `cs.sha512` | `a8f65421dad42655c806d378ac53586e` |
| `cs.sha3_256` | `820ad2d5a0392b7afa95ec1faa36ce66` |
| `cs.blake2b` | `c461ae8cbae12bc70769d4c0fd90f2cb` |
| `cs.shake256` | `59769a82de253bb5a62a37f147c79a39` |
| `C0` | `ae0db842561e11946f690efe6bcc82fcf5ca4484c827ef601886b505007c1e5a` |
| `C.sha512` | `ae5d6c070e44b772fe9d72477d3116815f13641864f4a6a14274d7d7ee300158` |
| `C.sha3_256` | `e3017c327db879b045705cfcf71bb1b83e65b1c744bb685276dd0e18ac528622` |
| `C.blake2b` | `1ca7083b0748aaa2d034b28f8f356c49af2ca1223cd7a47da2deeefef1985dd1` |
| `C.shake256` | `c352d68bc5744fdf49801b281e95f9fd8106d1462c7da640f1653af7a3a97960` |
| `K` | `3ca476c7e7de3a2b4d3089e27046b071ba96e13ff8c223ae7f94b8c3102fbd91` |
| `key` | `6a2e245ae15d0e720dadd81ec44279b9121804483921b4d60249863ed8a15d4c` |
| `aad_len` | `556` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.36 v14 independent, Whirlpool ×2 [1.4.x only]
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_indep_whirlpool.enc`; password `spec-vector-password`; size 641 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 14,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "7xvDpBlqOJuYViQrqcD2MA==",
  "hash_config": {
   "whirlpool": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 64,
    "r": 1,
    "p": 1,
    "rounds": 1
   }
  }
 },
 "hashes": {},
 "encryption": {
  "algorithm": "aes-gcm",
  "encryption_data": "aes-gcm"
 },
 "aead_binding": true,
 "xor_mode": "independent"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiN3h2RHBCbHFPSnVZVmlRcnFjRDJNQT09IiwgImhhc2hfY29uZmlnIjogeyJ3aGlybHBvb2wiOiB7InJvdW5kcyI6IDJ9fSwgImtkZl9jb25maWciOiB7InNjcnlwdCI6IHsiZW5hYmxlZCI6IHRydWUsICJuIjogNjQsICJyIjogMSwgInAiOiAxLCAicm91bmRzIjogMX19fSwgImhhc2hlcyI6IHt9LCAiZW5jcnlwdGlvbiI6IHsiYWxnb3JpdGhtIjogImFlcy1nY20iLCAiZW5jcnlwdGlvbl9kYXRhIjogImFlcy1nY20ifSwgImFlYWRfYmluZGluZyI6IHRydWUsICJ4b3JfbW9kZSI6ICJpbmRlcGVuZGVudCIsICJlbmNyeXB0ZWRfYXQiOiAiMjAyNi0wOS0xOFQxMTozMjo1MVoifQ==
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `ef1bc3a4196a389b9856242ba9c0f630` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f726400000010ef1bc3a4196a389b9856242ba9c0f63000000000` |
| `x` | `a1c1306197674c6f5db70cb8117226e9d0bf4d5c0466929a196a2c73bbf6703c` |
| `cs.whirlpool` | `821d75a953ff9ea4a2479fc96e34c52b` |
| `cs.scrypt` | `77a50afa716d84186e043175de58c7ee` |
| `C0` | `a1c1306197674c6f5db70cb8117226e9d0bf4d5c0466929a196a2c73bbf6703c` |
| `C.whirlpool` | `e09957ce3f2d6159bf47c30f76f74973815fa572c3f49af88e266554f0b47620` |
| `C.scrypt` | `daa0f36c56711915666a795ecd2474a8c4dc94f7013db6600e164c0786d7c9d2` |
| `K` | `9bf894c3fe3b3423849ab6e9aaa11b32953c7cd9c6afbe02995a0520cd95cfce` |
| `key` | `4e49d8db43638e91d0f0136cfb875d8f2deb0565143497c14b2039097e5d4dab` |
| `aad_len` | `540` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.37 v14 cascade with alias names in cipher_chain (A-4)
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_cascade_alias.enc`; password `spec-vector-password`; size 1041 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 14,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "i9zU6wJaIXA1MGYNad2psg==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 64,
    "r": 1,
    "p": 1,
    "rounds": 1
   }
  }
 },
 "hashes": {},
 "encryption": {
  "cascade": true,
  "cipher_chain": [
   "aesgcm",
   "chacha20"
  ],
  "hkdf_hash": "sha256",
  "cascade_salt": "QMsj+q/HjE+ITfDf8GtDWuwqMeBVMSA636tawrt+AS0=",
  "layer_info": [
   {
    "cipher": "aes-256-gcm",
    "key_size": 32,
    "tag_size": 16
   },
   {
    "cipher": "chacha20-poly1305",
    "key_size": 32,
    "tag_size": 16
   }
  ],
  "total_overhead": 32,
  "pq_security_bits": 128
 },
 "aead_binding": true,
 "xor_mode": "independent"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiaTl6VTZ3SmFJWEExTUdZTmFkMnBzZz09IiwgImhhc2hfY29uZmlnIjogeyJzaGEyNTYiOiB7InJvdW5kcyI6IDJ9fSwgImtkZl9jb25maWciOiB7InNjcnlwdCI6IHsiZW5hYmxlZCI6IHRydWUsICJuIjogNjQsICJyIjogMSwgInAiOiAxLCAicm91bmRzIjogMX19fSwgImhhc2hlcyI6IHt9LCAiZW5jcnlwdGlvbiI6IHsiY2FzY2FkZSI6IHRydWUsICJjaXBoZXJfY2hhaW4iOiBbImFlc2djbSIsICJjaGFjaGEyMCJdLCAiaGtkZl9oYXNoIjogInNoYTI1NiIsICJjYXNjYWRlX3NhbHQiOiAiUU1zaitxL0hqRStJVGZEZjhHdERXdXdxTWVCVk1TQTYzNnRhd3J0K0FTMD0iLCAibGF5ZXJfaW5mbyI6IFt7ImNpcGhlciI6ICJhZXMtMjU2LWdjbSIsICJrZXlfc2l6ZSI6IDMyLCAidGFnX3NpemUiOiAxNn0sIHsiY2lwaGVyIjogImNoYWNoYTIwLXBvbHkxMzA1IiwgImtleV9zaXplIjogMzIsICJ0YWdfc2l6ZSI6IDE2fV0sICJ0b3RhbF9vdmVyaGVhZCI6IDMyLCAicHFfc2VjdXJpdHlfYml0cyI6IDEyOH0sICJhZWFkX2JpbmRpbmciOiB0cnVlLCAiZW5jcnlwdGVkX2F0IjogIjIwMjYtMDktMThUMTE6MzI6NTFaIiwgInhvcl9tb2RlIjogImluZGVwZW5kZW50In0=
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `8bdcd4eb025a21703530660d69dda9b2` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f7264000000108bdcd4eb025a21703530660d69dda9b200000000` |
| `x` | `be47c5460a2534415558eb9b080b0c06ca59416ed64111487e91bb08dd87e3b8` |
| `cs.sha256` | `c3e7bd89e05696b2a79990786a22fb49` |
| `cs.scrypt` | `93c760deb74a378b27741595b6cf5910` |
| `C0` | `be47c5460a2534415558eb9b080b0c06ca59416ed64111487e91bb08dd87e3b8` |
| `C.sha256` | `c19fe515b6a8e2bcc79ec1bdd492e7300468da8ffad5b872b8f458445124f875` |
| `C.scrypt` | `773fb9b979e53e3aa50575fca1eb77c92a9eb8abcd9771583dedc6e9a14d5cfb` |
| `K` | `08e799eac568e8c737c35fda7d729cffe4af234ae103d862fb8825a52dee4736` |
| `key` | `08e799eac568e8c737c35fda7d729cffe4af234ae103d862fb8825a52dee4736` |
| `aad_len` | `904` |
| `cascade.layer0.key` | `10a173b3a182820e6e6f23db885095cd1d5cfcacd4cd9cdecd69709fab124d75` |
| `cascade.layer0.salt` | `e50d4dc3d19b35ec4443688dda0c5fc78553c3f14d416bea4093c7df9855dd5e` |
| `cascade.layer1.key` | `9dfd77b0834a6e3caa52f8996f2d29d806b6a075d4a76b99b07d681095df0968` |
| `cascade.layer1.salt` | `83117c51b52c53b10a7c349cfd7ee6ed57b659b13cc01ae68d1bc0ebd2c5c11a` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.38 v14 streaming, AES-SIV, one chunk (A-3)
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_stream_aessiv.enc`; password `spec-vector-password`; size 858 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 14,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "OD/G8OLlnDT05/lJOu3eiA==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 64,
    "r": 1,
    "p": 1,
    "rounds": 1
   }
  }
 },
 "hashes": {},
 "encryption": {
  "cascade": false,
  "algorithm": "aes-siv",
  "encryption_data": "aes-gcm",
  "pq_security_bits": 128
 },
 "aead_binding": true,
 "streaming": {
  "enabled": true,
  "chunk_size": 1024,
  "chunk_count": 1,
  "nonce_prefix": "SdPLrZ8nfwiAcox631vfdw=="
 },
 "xor_mode": "independent"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiT0QvRzhPTGxuRFQwNS9sSk91M2VpQT09IiwgImhhc2hfY29uZmlnIjogeyJzaGEyNTYiOiB7InJvdW5kcyI6IDJ9fSwgImtkZl9jb25maWciOiB7InNjcnlwdCI6IHsiZW5hYmxlZCI6IHRydWUsICJuIjogNjQsICJyIjogMSwgInAiOiAxLCAicm91bmRzIjogMX19fSwgImhhc2hlcyI6IHt9LCAiZW5jcnlwdGlvbiI6IHsiY2FzY2FkZSI6IGZhbHNlLCAiYWxnb3JpdGhtIjogImFlcy1zaXYiLCAiZW5jcnlwdGlvbl9kYXRhIjogImFlcy1nY20iLCAicHFfc2VjdXJpdHlfYml0cyI6IDEyOH0sICJhZWFkX2JpbmRpbmciOiB0cnVlLCAiZW5jcnlwdGVkX2F0IjogIjIwMjYtMDktMThUMTE6MzI6NTFaIiwgInN0cmVhbWluZyI6IHsiZW5hYmxlZCI6IHRydWUsICJjaHVua19zaXplIjogMTAyNCwgImNodW5rX2NvdW50IjogMSwgIm5vbmNlX3ByZWZpeCI6ICJTZFBMclo4bmZ3aUFjb3g2MzF2ZmR3PT0ifSwgInhvcl9tb2RlIjogImluZGVwZW5kZW50In0=
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `383fc6f0e2e59c34f4e7f9493aedde88` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f726400000010383fc6f0e2e59c34f4e7f9493aedde8800000000` |
| `x` | `b1760f5fed90c7bc67b7284724208744fe441946f21f0c4873a1de16a61b3aca` |
| `cs.sha256` | `e70601d037e1947ad8fba6c76b79d67f` |
| `cs.scrypt` | `a0d1732fe3fc4665d4ffaae8344cb789` |
| `C0` | `4c8b59e83507a40d9e6e18b880c429a922d7d80cef28d94ef48178000682581c2932a0fe9fe16a6cb1c8eb9d7da42de8bcab8cc5a810b1dc5698809353f37a01` |
| `C.sha256` | `65bb38e777f60311ae213bae510f4a38b2257026d25424de6914f89e5401c964f4622e5dfa3f342030d6cf84ae2e4a2b043d257c6938f171bd3873c26284a906` |
| `C.scrypt` | `ecaa02454f0451b8ef6818afda59847e17368cc9eba67133809e9dfe11643275de01640f491dbf9cece2d63828ee93db1b89346dea5b1f3919c40e5f27c73163` |
| `K` | `c59a634a0df5f6a4df273bb90b92e7ef87c424e3d6da8ca31d0b1d6043e7a30d0351eaac2cc3e1d06dfcf221fb64f418a31f9dd42b735f94f264fd0e16b0e264` |
| `key` | `42c7ea2ebacaaed1eb3a3ae275817ff70f323a214224d2698ef946f843d496327ce2fa53b6f4b24de4b4035a6f7c506c9c54500aa55fa132d88c588208b9d3fe` |
| `aad_len` | `744` |
| `stream.nonce0` | `d4d614b15dd37e84d7e5e51753fbd4d4` |
| `stream.aad0` | `65794a6d62334a7459585266646d567963326c7662694936494445304c4341696257396b5a53493649434a7a655731745a58527961574d694c4341695a47567961585a6864476c76626c396a6232356d615763694f694237496e4e68624851694f69416954305176527a685054477875524651774e533973536b39314d3256705154303949697767496d686863326866593239755a6d6c6e496a6f6765794a7a614745794e5459694f694237496e4a766457356b6379493649444a3966537767496d746b5a6c396a6232356d615763694f694237496e4e6a636e6c7764434936494873695a573568596d786c5a434936494852796457557349434a75496a6f674e6a517349434a79496a6f674d537767496e41694f6941784c434169636d3931626d527a496a6f674d58313966537767496d68686332686c63794936494874394c4341695a57356a636e6c7764476c7662694936494873695932467a5932466b5a53493649475a6862484e6c4c4341695957786e62334a7064476874496a6f67496d466c6379317a615859694c4341695a57356a636e6c7764476c76626c396b59585268496a6f67496d466c6379316e593230694c434169634846666332566a64584a7064486c66596d6c3063794936494445794f48307349434a685a57466b58324a70626d5270626d63694f694230636e566c4c4341695a57356a636e6c776447566b58324630496a6f67496a49774d6a59744d446b744d5468554d5445364d7a49364e54466149697767496e4e30636d566862576c755a794936494873695a573568596d786c5a434936494852796457557349434a6a614856756131397a6158706c496a6f674d5441794e437767496d4e6f6457357258324e7664573530496a6f674d537767496d3576626d4e6c583342795a575a706543493649434a545a46424d636c6f34626d5a336155466a623367324d7a46325a6d52335054306966537767496e6876636c39746232526c496a6f67496d6c755a4756775a57356b5a573530496e303d3a000000003a00000001` |
| `stream.aessiv` | `derived nonce discarded; S2V input is [aad_i] only` |
| `stream.hmac_key` | `c102fdde15491c257307ddc485e4be2ba4ad6ec7efb90083e6f687740d2cedb7` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.39 v14 cascade over streaming written by 1.4.x (cascade_nonce_scheme absent), three chunks
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_cascade_stream_14x.enc`; password `spec-vector-password`; size 3473 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 14,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "jDxJQDpeJASP/NagMsn1KA==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 64,
    "r": 1,
    "p": 1,
    "rounds": 1
   }
  }
 },
 "hashes": {},
 "encryption": {
  "cascade": true,
  "cipher_chain": [
   "aes-256-gcm",
   "chacha20-poly1305"
  ],
  "hkdf_hash": "sha256",
  "cascade_salt": "4z9XW8nBAlwfaPc3rat8HHlP/waNmQnde7OHSjEIxOI=",
  "layer_info": [
   {
    "cipher": "aes-256-gcm",
    "key_size": 32,
    "tag_size": 16
   },
   {
    "cipher": "chacha20-poly1305",
    "key_size": 32,
    "tag_size": 16
   }
  ],
  "total_overhead": 32,
  "pq_security_bits": 128
 },
 "aead_binding": true,
 "streaming": {
  "enabled": true,
  "chunk_size": 1024,
  "chunk_count": 3,
  "nonce_prefix": "9i9wuTq9igo87xAPcQWLVg=="
 },
 "xor_mode": "independent"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiakR4SlFEcGVKQVNQL05hZ01zbjFLQT09IiwgImhhc2hfY29uZmlnIjogeyJzaGEyNTYiOiB7InJvdW5kcyI6IDJ9fSwgImtkZl9jb25maWciOiB7InNjcnlwdCI6IHsiZW5hYmxlZCI6IHRydWUsICJuIjogNjQsICJyIjogMSwgInAiOiAxLCAicm91bmRzIjogMX19fSwgImhhc2hlcyI6IHt9LCAiZW5jcnlwdGlvbiI6IHsiY2FzY2FkZSI6IHRydWUsICJjaXBoZXJfY2hhaW4iOiBbImFlcy0yNTYtZ2NtIiwgImNoYWNoYTIwLXBvbHkxMzA1Il0sICJoa2RmX2hhc2giOiAic2hhMjU2IiwgImNhc2NhZGVfc2FsdCI6ICI0ejlYVzhuQkFsd2ZhUGMzcmF0OEhIbFAvd2FObVFuZGU3T0hTakVJeE9JPSIsICJsYXllcl9pbmZvIjogW3siY2lwaGVyIjogImFlcy0yNTYtZ2NtIiwgImtleV9zaXplIjogMzIsICJ0YWdfc2l6ZSI6IDE2fSwgeyJjaXBoZXIiOiAiY2hhY2hhMjAtcG9seTEzMDUiLCAia2V5X3NpemUiOiAzMiwgInRhZ19zaXplIjogMTZ9XSwgInRvdGFsX292ZXJoZWFkIjogMzIsICJwcV9zZWN1cml0eV9iaXRzIjogMTI4fSwgImFlYWRfYmluZGluZyI6IHRydWUsICJlbmNyeXB0ZWRfYXQiOiAiMjAyNi0wOS0xOFQxMTozNTo1MloiLCAic3RyZWFtaW5nIjogeyJlbmFibGVkIjogdHJ1ZSwgImNodW5rX3NpemUiOiAxMDI0LCAiY2h1bmtfY291bnQiOiAzLCAibm9uY2VfcHJlZml4IjogIjlpOXd1VHE5aWdvODd4QVBjUVdMVmc9PSJ9LCAieG9yX21vZGUiOiAiaW5kZXBlbmRlbnQifQ==
```
The cascade layer values below are labelled by chunk index (`cascade.chunkN.…`). Under the 1.4.x rule the per-chunk cascade salt is `cascade_salt || nonce_N`, so every chunk has its own layer salts and keys; the values that spec 1.3 published under the bare labels `cascade.layer0.*` / `cascade.layer1.*` were those of chunk index 2, the final chunk **[corrected in 1.3.1]**.

Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `8c3c49403a5e24048ffcd6a032c9f528` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f7264000000108c3c49403a5e24048ffcd6a032c9f52800000000` |
| `x` | `6bfcfaf1bc5730618707eac959b2fea9ec88ea70eb5887e94e6074f213f16ff9` |
| `cs.sha256` | `a4c6835ef21b9601bf3b1e757be62403` |
| `cs.scrypt` | `457db489b9b850da3aee373026427e3a` |
| `C0` | `6bfcfaf1bc5730618707eac959b2fea9ec88ea70eb5887e94e6074f213f16ff9` |
| `C.sha256` | `ad867a70589b57910b8350d49ca74e54e491b878ccfd46787af8a01b30046e6f` |
| `C.scrypt` | `d3f99cca8f6741d2b25490d61ba9e5f2b6142dc6a90f3c4c9910f24a1442d7d7` |
| `K` | `15831c4b6bab26223ed02acbdebc550fbe0d7fce8eaafdddad8826a337b7d641` |
| `key` | `15831c4b6bab26223ed02acbdebc550fbe0d7fce8eaafdddad8826a337b7d641` |
| `aad_len` | `1076` |
| `stream.nonce0` | `a47957a7867ad3fcbf2c6ead` |
| `stream.aad0` | `65794a6d62334a7459585266646d567963326c7662694936494445304c4341696257396b5a53493649434a7a655731745a58527961574d694c4341695a47567961585a6864476c76626c396a6232356d615763694f694237496e4e68624851694f694169616b5234536c46456347564b51564e514c3035685a30317a626a464c5154303949697767496d686863326866593239755a6d6c6e496a6f6765794a7a614745794e5459694f694237496e4a766457356b6379493649444a3966537767496d746b5a6c396a6232356d615763694f694237496e4e6a636e6c7764434936494873695a573568596d786c5a434936494852796457557349434a75496a6f674e6a517349434a79496a6f674d537767496e41694f6941784c434169636d3931626d527a496a6f674d58313966537767496d68686332686c63794936494874394c4341695a57356a636e6c7764476c7662694936494873695932467a5932466b5a534936494852796457557349434a6a6158426f5a584a6659326868615734694f694262496d466c637930794e5459745a324e7449697767496d4e6f59574e6f595449774c58427662486b784d7a4131496c307349434a6f6132526d58326868633267694f694169633268684d6a553249697767496d4e6863324e685a475666633246736443493649434930656a6c59567a6875516b467364325a6855474d7a636d46304f456849624641766432464f625646755a47553354306854616b564a6545394a5053497349434a7359586c6c636c3970626d5a76496a6f675733736959326c7761475679496a6f67496d466c637930794e5459745a324e7449697767496d746c6556397a6158706c496a6f674d7a497349434a305957646663326c365a534936494445326653776765794a6a6158426f5a5849694f69416959326868593268684d6a4174634739736554457a4d4455694c4341696132563558334e70656d55694f69417a4d697767496e52685a31397a6158706c496a6f674d545a3958537767496e527664474673583239325a584a6f5a57466b496a6f674d7a497349434a776356397a5a574e31636d6c30655639696158527a496a6f674d54493466537767496d466c59575266596d6c755a476c755a794936494852796457557349434a6c626d4e79655842305a575266595851694f6941694d6a41794e6930774f5330784f4651784d546f7a4e546f314d6c6f694c434169633352795a5746746157356e496a6f6765794a6c626d46696247566b496a6f6764484a315a537767496d4e6f6457357258334e70656d55694f6941784d4449304c43416959326831626d746659323931626e51694f69417a4c434169626d39755932566663484a6c5a6d6c34496a6f67496a6c704f58643156484535615764764f4464345156426a5556644d566d633950534a394c43416965473979583231765a4755694f6941696157356b5a58426c626d526c626e516966513d3d3a000000003a00000003` |
| `stream.cascade_scheme` | `1.4.x (cascade_salt || chunk nonce)` |
| `cascade.chunk0.layer0.salt` | `4754514aed08de042d48db43446870c15297a64660b889bc06eae7d546f5e7c7` |
| `cascade.chunk0.layer0.key` | `b533f5e5aa6193531e5861ec9925dbef143be5501182987e1c2e9a88a9121179` |
| `cascade.chunk0.layer1.salt` | `235584bb3675050920c4c8a6c81a178314c1de2c265196e878dc1bf09b95d98a` |
| `cascade.chunk0.layer1.key` | `e90358c6fd922c32d4d0ae92e21ac398f76f00ad863b8431fce39ed92699d64b` |
| `cascade.chunk1.layer0.salt` | `3660b5b5a2b7868cd51cb4da55aa19d15a65496e094ee8311dd8648908252795` |
| `cascade.chunk1.layer0.key` | `0a54389c93615da11ab3a404cd39b1e5c6ab8e7298c16f8472c2a9df1735992e` |
| `cascade.chunk1.layer1.salt` | `6a3a444a71f0c9c4e115dbb2c0063e783cca22f93bdfb72df3ad3369bdae14ca` |
| `cascade.chunk1.layer1.key` | `de492af256f1568c0ac3476e6cec27b82969c02a0e4e47fede9e8e8fcb072f3b` |
| `cascade.chunk2.layer0.salt` | `52c6972c9950eed32c5a8fe926c74a3879b9671f293f98031993694dbe45bf60` |
| `cascade.chunk2.layer0.key` | `65018eddf71cbc4cbcce288dbd7cfa5027b53bf923790f263a1da6492e29dbc6` |
| `cascade.chunk2.layer1.salt` | `d810b799e8b7083b20788ec9186bc12d089e5deec7f3fe9586a2df37ec5b4dd2` |
| `cascade.chunk2.layer1.key` | `2690c9a711c10b1dd9b1a9271c97190f7a399bf57787d5079d7184e2256bdfca` |
| `stream.hmac_key` | `e6be0c75accc9962245c14fd7e0e62795bc048faf2fb61a636dd32aae5f73e02` |

Plaintext (2160 bytes): `b'openssl_encrypt FORMAT.md two-chunk streaming vector, line 00 of 24: the quick brown fox.\nopenssl_encrypt FORMAT.md two-chunk streaming vector, line 01 of 24: the quick brown fox.\nopenssl_encrypt FORMAT.md two-chunk streaming vector, line 02 of 24: the quick brown fox.\nopenssl_encrypt FORMAT.md two-chunk streaming vector, line 03 of 24: the quick brown fox.\nopenssl_encrypt FORMAT.md two-chunk streaming vector, line 04 of 24: the quick brown fox.\nopenssl_encrypt FORMAT.md two-chunk streaming vector, line 05 of 24: the quick brown fox.\nopenssl_encrypt FORMAT.md two-chunk streaming vector, line 06 of 24: the quick brown fox.\nopenssl_encrypt FORMAT.md two-chunk streaming vector, line 07 of 24: the quick brown fox.\nopenssl_encrypt FORMAT.md two-chunk streaming vector, line 08 of 24: the quick brown fox.\nopenssl_encrypt FORMAT.md two-chunk streaming vector, line 09 of 24: the quick brown fox.\nopenssl_encrypt FORMAT.md two-chunk streaming vector, line 10 of 24: the quick brown fox.\nopenssl_encrypt FORMAT.md two-chunk streaming vector, line 11 of 24: the quick brown fox.\nopenssl_encrypt FORMAT.md two-chunk streaming vector, line 12 of 24: the quick brown fox.\nopenssl_encrypt FORMAT.md two-chunk streaming vector, line 13 of 24: the quick brown fox.\nopenssl_encrypt FORMAT.md two-chunk streaming vector, line 14 of 24: the quick brown fox.\nopenssl_encrypt FORMAT.md two-chunk streaming vector, line 15 of 24: the quick brown fox.\nopenssl_encrypt FORMAT.md two-chunk streaming vector, line 16 of 24: the quick brown fox.\nopenssl_encrypt FORMAT.md two-chunk streaming vector, line 17 of 24: the quick brown fox.\nopenssl_encrypt FORMAT.md two-chunk streaming vector, line 18 of 24: the quick brown fox.\nopenssl_encrypt FORMAT.md two-chunk streaming vector, line 19 of 24: the quick brown fox.\nopenssl_encrypt FORMAT.md two-chunk streaming vector, line 20 of 24: the quick brown fox.\nopenssl_encrypt FORMAT.md two-chunk streaming vector, line 21 of 24: the quick brown fox.\nopenssl_encrypt FORMAT.md two-chunk streaming vector, line 22 of 24: the quick brown fox.\nopenssl_encrypt FORMAT.md two-chunk streaming vector, line 23 of 24: the quick brown fox.\n'`; SHA-256 `7d07fa2a504dceb5fc9440815c8fe9ec26628bb21ba7f918154d271390b18659`.

### 13.40 v14 STANDARD template without RandomX: sha3_512, blake3, argon2 (B-56)
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_standard_norandomx.enc`; password `spec-vector-password`; size 761 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 14,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "1eCX2uT7tpV3r61mROLAIA==",
  "hash_config": {
   "sha3_512": {
    "rounds": 10000
   },
   "blake3": {
    "rounds": 10000
   }
  },
  "kdf_config": {
   "argon2": {
    "enabled": true,
    "rounds": 10,
    "time_cost": 3,
    "memory_cost": 65536,
    "parallelism": 4,
    "hash_len": 32,
    "type": 2
   }
  }
 },
 "hashes": {},
 "encryption": {
  "algorithm": "aes-gcm",
  "encryption_data": "aes-gcm"
 },
 "aead_binding": true,
 "xor_mode": "independent"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiMWVDWDJ1VDd0cFYzcjYxbVJPTEFJQT09IiwgImhhc2hfY29uZmlnIjogeyJzaGEzXzUxMiI6IHsicm91bmRzIjogMTAwMDB9LCAiYmxha2UzIjogeyJyb3VuZHMiOiAxMDAwMH19LCAia2RmX2NvbmZpZyI6IHsiYXJnb24yIjogeyJlbmFibGVkIjogdHJ1ZSwgInJvdW5kcyI6IDEwLCAidGltZV9jb3N0IjogMywgIm1lbW9yeV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJoYXNoX2xlbiI6IDMyLCAidHlwZSI6IDJ9fX0sICJoYXNoZXMiOiB7fSwgImVuY3J5cHRpb24iOiB7ImFsZ29yaXRobSI6ICJhZXMtZ2NtIiwgImVuY3J5cHRpb25fZGF0YSI6ICJhZXMtZ2NtIn0sICJhZWFkX2JpbmRpbmciOiB0cnVlLCAieG9yX21vZGUiOiAiaW5kZXBlbmRlbnQiLCAiZW5jcnlwdGVkX2F0IjogIjIwMjYtMDktMThUMTI6MDU6NDZaIn0=
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `d5e097dae4fbb69577afad6644e2c020` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f726400000010d5e097dae4fbb69577afad6644e2c02000000000` |
| `x` | `9e2bae8711df0491247e642f0d539b2122df7796237deb92409130ab22c55496` |
| `cs.sha3_512` | `b848e2c67f273e929e67ce4f62759e4a` |
| `cs.blake3` | `7aeff9324e252debbaa1082c6f4c8bcc` |
| `cs.argon2` | `97617718e4511c2cdcdc9ecb0bb6931f` |
| `C0` | `9e2bae8711df0491247e642f0d539b2122df7796237deb92409130ab22c55496` |
| `C.sha3_512` | `b8c4d529fbf256a7b1efd004e7bcbc334336628a6d7dce0fc6dc49e23ae08c26` |
| `C.blake3` | `e961b1c2fe7dce623d2845c74cd65f7b430bd31aca599f4d5008262f2ed0868a` |
| `C.argon2` | `ab1e20b0148cd352d609f91d17e6fe8e36788aea4f18dfa5430903b70de32367` |
| `K` | `6490eadc00dc4f067eb008f1b1df86e7149a4ceccb416575954c5cd13b167d5d` |
| `key` | `bfbcd1090c0c29563da2efc0283b5ae57aab6df6fea1ff6e40dc5133a5084191` |
| `aad_len` | `660` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.41 v14, non-ASCII password café (NFC, UTF-8) (A-8)
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_utf8_password.enc`; password `café`; size 637 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 14,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "F+6OiHia8CiCUuGE+7UP9w==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 64,
    "r": 1,
    "p": 1,
    "rounds": 1
   }
  }
 },
 "hashes": {},
 "encryption": {
  "algorithm": "aes-gcm",
  "encryption_data": "aes-gcm"
 },
 "aead_binding": true,
 "xor_mode": "independent"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiRis2T2lIaWE4Q2lDVXVHRSs3VVA5dz09IiwgImhhc2hfY29uZmlnIjogeyJzaGEyNTYiOiB7InJvdW5kcyI6IDJ9fSwgImtkZl9jb25maWciOiB7InNjcnlwdCI6IHsiZW5hYmxlZCI6IHRydWUsICJuIjogNjQsICJyIjogMSwgInAiOiAxLCAicm91bmRzIjogMX19fSwgImhhc2hlcyI6IHt9LCAiZW5jcnlwdGlvbiI6IHsiYWxnb3JpdGhtIjogImFlcy1nY20iLCAiZW5jcnlwdGlvbl9kYXRhIjogImFlcy1nY20ifSwgImFlYWRfYmluZGluZyI6IHRydWUsICJ4b3JfbW9kZSI6ICJpbmRlcGVuZGVudCIsICJlbmNyeXB0ZWRfYXQiOiAiMjAyNi0wOS0xOFQxMTozMjo1MloifQ==
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `17ee8e88789af0288252e184fbb50ff7` |
| `seed_tlv` | `00000005636166c3a90000001017ee8e88789af0288252e184fbb50ff700000000` |
| `x` | `f7b5181156041bc6a637bea53566df221d4c1517f20165302842eedd3a4aaed7` |
| `cs.sha256` | `86655641a0d55781041423346f0b0044` |
| `cs.scrypt` | `18edf3a5c5d0a0da4a996076450cfefb` |
| `C0` | `f7b5181156041bc6a637bea53566df221d4c1517f20165302842eedd3a4aaed7` |
| `C.sha256` | `bef4f778685da4b230e234b4d5f8dbdba64bf9bbe5f1533316392472d76f68d7` |
| `C.scrypt` | `2b050164105173a3ee0280cde29ad7e3ca8d19e3418c8e0693c91881f5da7c5e` |
| `K` | `6244ee0d2e08ccd778d70adc0204d31a718af54f567cb805adb2d22e18ffba5e` |
| `key` | `4dec5da7e9e07cfcb04330b225e715c181ab88ce1da4311be45f86190fcc9c4e` |
| `aad_len` | `536` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.42 envelope file, aes-siv bulk cipher with the 32-byte DEK (B-40)
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_envelope_aessiv.enc`; password `spec-vector-password`; size 801 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 14,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "llvjRaY7+TJbp2Dv443Evw==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 64,
    "r": 1,
    "p": 1,
    "rounds": 1
   }
  }
 },
 "hashes": {},
 "encryption": {
  "algorithm": "aes-siv",
  "encryption_data": "aes-gcm",
  "wrapped_dek": "1tZSe5CT1tPELLTze+/iuxzs9mTZFGTdwXlYR3bkyz9tGB9ytfBBp+aRev8hBbB2GNFu9BaqRgiHwjSZ",
  "dek_slot_count": 0
 },
 "aead_binding": true,
 "xor_mode": "independent"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAibGx2alJhWTcrVEpicDJEdjQ0M0V2dz09IiwgImhhc2hfY29uZmlnIjogeyJzaGEyNTYiOiB7InJvdW5kcyI6IDJ9fSwgImtkZl9jb25maWciOiB7InNjcnlwdCI6IHsiZW5hYmxlZCI6IHRydWUsICJuIjogNjQsICJyIjogMSwgInAiOiAxLCAicm91bmRzIjogMX19fSwgImhhc2hlcyI6IHt9LCAiZW5jcnlwdGlvbiI6IHsiYWxnb3JpdGhtIjogImFlcy1zaXYiLCAiZW5jcnlwdGlvbl9kYXRhIjogImFlcy1nY20iLCAid3JhcHBlZF9kZWsiOiAiMXRaU2U1Q1QxdFBFTExUemUrL2l1eHpzOW1UWkZHVGR3WGxZUjNia3l6OXRHQjl5dGZCQnArYVJldjhoQmJCMkdORnU5QmFxUmdpSHdqU1oiLCAiZGVrX3Nsb3RfY291bnQiOiAwfSwgImFlYWRfYmluZGluZyI6IHRydWUsICJ4b3JfbW9kZSI6ICJpbmRlcGVuZGVudCIsICJlbmNyeXB0ZWRfYXQiOiAiMjAyNi0wOS0xOFQxMTozMjo1MloifQ==
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `965be345a63bf9325ba760efe38dc4bf` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f726400000010965be345a63bf9325ba760efe38dc4bf00000000` |
| `x` | `6b760eaea7f29354cbd573fdecfe0cc59a9ba95bd0ec31569a06795c69c76b6a` |
| `cs.sha256` | `d593f0dd44c27d94b170e0d9517659e6` |
| `cs.scrypt` | `ce5743f955f3c35aaac2777c3af27053` |
| `C0` | `9379dc729018f053cff89c74e66b20e5dad41f4b952e0e2b91d74587434ab476c330e3eb56d4480d4e8279f15efd683635b486941a28fa74c83b904853563b1b` |
| `C.sha256` | `9e29d053ba396d9afdc54dbc1bb174cdcf529bd05c7595395d1bdeef1dc11428df718fbbe586ec2e8033a532802f7ea662b7baf6ce28f6f92ac9427a06079091` |
| `C.scrypt` | `3b09c9693be4902c8e16566e991627c6cc60519c9f38af2ead3d9d6ca76a5ce76896b10dec6363c1938a2cdb6bc2273ae7666a7a175c78fe9c67f5e9f9175f5c` |
| `K` | `3659c54811c50de5bc2b87a664cc73eed9e6d5075663343c61f10604f9e1fcb974d7dd5d5f31c7e25d3bf018b51031aab0655618c35c74737e9527dbac46f4d6` |
| `key` | `9200212750b91648e311baa1cd80467e53d9689807b2a75d3e0f0d4c7bb81fbee2758f7f0ffa0c3b898495b8599c5a2fe39489291a7a6233f2496ba13029342c` |
| `envelope.wrap_key` | `498602ba1cfa7b6d566671bae0049b120228f231ff233cb179e8458c4a41eb04` |
| `envelope.dek` | `634177e7fffb1084cc0c59640b63cf02d5118905bdd1f26c8106085d7bd89155` |
| `aad_len` | `200` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.43 envelope file with dek_slot_count 0 and no dek_slots_mac (A-6)
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_envelope_noslots.enc`; password `spec-vector-password`; size 797 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 14,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "MX1zj0LM3C8AHgFmtIoCvQ==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 64,
    "r": 1,
    "p": 1,
    "rounds": 1
   }
  }
 },
 "hashes": {},
 "encryption": {
  "algorithm": "aes-gcm",
  "encryption_data": "aes-gcm",
  "wrapped_dek": "XbRPorCLMy6cJWgikOQqUt8eTGCe/17IATBM5WI2ShrXhYpN9P7GW096A89+2YUonlGrbCHojsh1ARHd",
  "dek_slot_count": 0
 },
 "aead_binding": true,
 "xor_mode": "independent"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiTVgxemowTE0zQzhBSGdGbXRJb0N2UT09IiwgImhhc2hfY29uZmlnIjogeyJzaGEyNTYiOiB7InJvdW5kcyI6IDJ9fSwgImtkZl9jb25maWciOiB7InNjcnlwdCI6IHsiZW5hYmxlZCI6IHRydWUsICJuIjogNjQsICJyIjogMSwgInAiOiAxLCAicm91bmRzIjogMX19fSwgImhhc2hlcyI6IHt9LCAiZW5jcnlwdGlvbiI6IHsiYWxnb3JpdGhtIjogImFlcy1nY20iLCAiZW5jcnlwdGlvbl9kYXRhIjogImFlcy1nY20iLCAid3JhcHBlZF9kZWsiOiAiWGJSUG9yQ0xNeTZjSldnaWtPUXFVdDhlVEdDZS8xN0lBVEJNNVdJMlNoclhoWXBOOVA3R1cwOTZBODkrMllVb25sR3JiQ0hvanNoMUFSSGQiLCAiZGVrX3Nsb3RfY291bnQiOiAwfSwgImFlYWRfYmluZGluZyI6IHRydWUsICJ4b3JfbW9kZSI6ICJpbmRlcGVuZGVudCIsICJlbmNyeXB0ZWRfYXQiOiAiMjAyNi0wOS0xOFQxMTozMjo1MloifQ==
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `317d738f42ccdc2f001e0166b48a02bd` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f726400000010317d738f42ccdc2f001e0166b48a02bd00000000` |
| `x` | `7559f201aa2a456ebf4370db42cbead2f411f98e873f241be95ad08332babb5a` |
| `cs.sha256` | `1d5aff2b11a5ef659835a267e6153298` |
| `cs.scrypt` | `eb7cebe5f4b06a4186c9fbb1a7491464` |
| `C0` | `7559f201aa2a456ebf4370db42cbead2f411f98e873f241be95ad08332babb5a` |
| `C.sha256` | `7040f07e99fdba5b0eb628be0e753e355916f266294b322815cbfbcdee5dd5fa` |
| `C.scrypt` | `c81218697affb7c26f8cc17f16e1b73c5f42ac45201c994637891397d2defefb` |
| `K` | `cd0b1a16492848f7de79991a5a5f63dbf245a7ad8e688f75cb1838d90e39905b` |
| `key` | `18beca2561e7d196912a41823f9e66a3833db473178bda0f7d084a324400ff14` |
| `envelope.wrap_key` | `9892f7670d35bd130d6c0787ed783716e2e122bad8e3350abe8289d2a5b070dc` |
| `envelope.dek` | `4b7121f369810818213327bc47290fdd4b39bd13b3c841c806bbd4acec9ec54e` |
| `aad_len` | `200` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.44 envelope file unlocked through its pqc recovery slot
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_envelope_pqc_slot.enc`; password `wrong-password`; size 3285 bytes. Recovery slot `pqc`.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 14,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "OiETqEtfyJ2bXoAW5zdEbg==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 64,
    "r": 1,
    "p": 1,
    "rounds": 1
   }
  }
 },
 "hashes": {},
 "encryption": {
  "algorithm": "aes-gcm",
  "encryption_data": "aes-gcm",
  "wrapped_dek": "8qAGikRVaWzfM6iWQ2Ac97pyMO+g4aB5+0W73s7OrB2OA7WZPBeGXPmTHxQbJ4952N3FIkBDA7xQJKcV",
  "dek_slot_count": 1,
  "dek_slots": [
   {
    "id": "pqc-0",
    "type": "pqc",
    "wrap": "Pe773rQPLAKldBd0f8JJGPCKhPwhu1a05DBQRfU1aKiwMKgJ87Vrxp2+sfaxjx+HLszijJhZWZBm9shz",
    "params": {
     "salt": "h/wyS16FNN2FrXDIgGXLmw==",
     "kem_algorithm": "ML-KEM-768",
     "encapsulated_key": "<b64, 1088 bytes>",
     "key_id": "c3:88:78:60:54:df:ee:97:07:c3:3a:4f:ae:ce:e0:95:dd:3b:ba:d6:0d:4c:43:84:2e:68:d0:8d:99:1d:9b:00"
    }
   }
  ],
  "dek_slots_mac": "mAihRxew16WOKvbaqnq35Hxi2RhRJGsQy+gdEv18FBA="
 },
 "aead_binding": true,
 "xor_mode": "independent"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiT2lFVHFFdGZ5SjJiWG9BVzV6ZEViZz09IiwgImhhc2hfY29uZmlnIjogeyJzaGEyNTYiOiB7InJvdW5kcyI6IDJ9fSwgImtkZl9jb25maWciOiB7InNjcnlwdCI6IHsiZW5hYmxlZCI6IHRydWUsICJuIjogNjQsICJyIjogMSwgInAiOiAxLCAicm91bmRzIjogMX19fSwgImhhc2hlcyI6IHt9LCAiZW5jcnlwdGlvbiI6IHsiYWxnb3JpdGhtIjogImFlcy1nY20iLCAiZW5jcnlwdGlvbl9kYXRhIjogImFlcy1nY20iLCAid3JhcHBlZF9kZWsiOiAiOHFBR2lrUlZhV3pmTTZpV1EyQWM5N3B5TU8rZzRhQjUrMFc3M3M3T3JCMk9BN1daUEJlR1hQbVRIeFFiSjQ5NTJOM0ZJa0JEQTd4UUpLY1YiLCAiZGVrX3Nsb3RfY291bnQiOiAxLCAiZGVrX3Nsb3RzIjogW3siaWQiOiAicHFjLTAiLCAidHlwZSI6ICJwcWMiLCAid3JhcCI6ICJQZTc3M3JRUExBS2xkQmQwZjhKSkdQQ0toUHdodTFhMDVEQlFSZlUxYUtpd01LZ0o4N1ZyeHAyK3NmYXhqeCtITHN6aWpKaFpXWkJtOXNoeiIsICJwYXJhbXMiOiB7InNhbHQiOiAiaC93eVMxNkZOTjJGclhESWdHWExtdz09IiwgImtlbV9hbGdvcml0aG0iOiAiTUwtS0VNLTc2OCIsICJlbmNhcHN1bGF0ZWRfa2V5IjogImhOMCs4di9WZk9yTzdpWEJveFJsdHBOSW5ZbkJTVllPSEpZL0RHVjlQWFhZOGpLNmd4TzZNK29sQnlQeno0dDdLcDJKaDgxUWQ5d3hkTlhkUGxjMlB3S1VpWWxGTDVoMDVJWUVRcEdzeHhXV0g4WXZZVmRHeHcyRGJsQjFMSTgrTWxYZXlPeDYycE9NYTJDd0ozRnc1dThXVXU3ZllXaHNCT1pUSTg2ajd4aThFSmNxRGpiZVBYYWtiMXozU3lTUkRTOWE0Z2pYN3VrbVY4TjhUK29IUWhUSUp3TnJWMnBwUG53M0lYdHViMkFBQzZYY1RKVHRYTnRKZlU5alZRSHN0ZXpKTkFldG1LejVrdktsb3FzcmlSRjZWL2dFd0dldFd0dUJVNlhIaEQrOXhjQzVZS3NKTFlrWnNodHVLekd5TFFtZHEwUlJYVlhHVFU5d3JpZlV6OXRSSjcrQVlTdlB0Q3FLMG05WWJYMUh1WVRWTzVENTZURnAzZk9DQm14dm9WWFZrN001QTFGbllkbWhDTER3R0dXZS9PbUlXU2hJUmYzRk5ScHJlaHhGUDhZMFVpQWFRbzNtWnlTL3pKYm9FQ0xSQzFsUkNDSkcvRGxZbkNBSndXV0doenF1QXFON2V6b0hOeTBncFNWNkRDOGZFSTJPM092U3l4UnRqOG4zKy9kWERiUHNxc2VzOXM2TjBPamc3SEQvejZaWW14a0g3K1pxemt6d05LWEJZUUp6T211b3dGcnVnSFcrdlpYSVhrYjFnc2oyNWtzWWhlY0JDcWRFcitPNGovL2dqUXVOaDllQ255SWdtRnIrbzJWcko5d1Q0ZDlNWXBVZjYvZjh5MGh3MDdFamNxbkZLWU8rS3ErRHE5bjFhVVZHVXZaanFBWnFSS0k2U1hESDhyb0JVNndDOXM2cDBZelhCdE4yNnVpaGxmZUpNUGcvQVMvakhKdU80NEE3ZUV6RDZ4L1VINmFsbFd4N0ZOUTBXZzVabFVXMXc4MVRrRU00cytHdGZERHdPR3dWNklhQ2ttR2VGNWNqYVBkelF6SXpzN1ljbjRGdjJHZlBiZDQ2Q3hGK0ZIZUxHUDNsRVdCcExYNGg1TVRIay9CUUhpdlZpR1NFSVJpNFJzOGFhM3BCLzFjalVvTG9zdGFXL0VXb25weHBWTmFNNVNMRGhzVzU2VW1mRXRQNEFaOXVLL1JaNUFwUTJTQ1hHaFdPZCtmbXJCTFRwM1FYUjlnU1RQTEd0TXJuaklXc2VXVkIwK2VURkdXNWhPRTVabGIwT0RnQjk2aFNKS0xSd3EzNk9tREh2UXF0dWxLa1BMZkl2MmR4aVlDaDdCd1ZRdnhzbHE3QU5HVU5ibDl1UnJKZXBvdElaVHVRSEthVXV1UXZGa3Y2T3VlTUhHZFp5UWgrOXRwQmVHOEFNVGgvQ3Zna0FRdzhyM2gyZ0JueHhVellNT251bUFOc2ZVaVl6TC9jRDNHQzAwRTV6VmtFK21oL0ZmemZRT3laM1BTVWFpQzJTZEoxclROMThXOGdXVDdnQjZYRkYzTWVjajlROW5tdHVOWVJuejF3cUZBa3IvKzNacFBBRndTa3FZUnBlM1ZXQmNBdEgvZUpWL0E4WHZOeHhiS1BETHgzT3hUYU5icUhIS1N6eXVlaFRVQW5lcjVFWkdyYUNYbFhDOEgzUktPWGlHOHN6d0FTU21hT3NPNXZNU2JCOVZwTXNMUTBiQkhLaHcyTFZnWERYU0VxcjdkNWcrTGwzdlBvazUyQ0s5cWFscXlJb3NNV1pXbE9oTWo1UUF1ODROcjh4TndmWE5NTHZMY29wbGI4MUxVeXdtME0rNWdsMFVhL3hBejFRS1c0QmhTZEFqcG4vWlRyNlk2dkRua3cvc2pBNmdrZzYvTS9Rc0Njc2NIVW1JYjlOT3ptWm9vPSIsICJrZXlfaWQiOiAiYzM6ODg6Nzg6NjA6NTQ6ZGY6ZWU6OTc6MDc6YzM6M2E6NGY6YWU6Y2U6ZTA6OTU6ZGQ6M2I6YmE6ZDY6MGQ6NGM6NDM6ODQ6MmU6Njg6ZDA6OGQ6OTk6MWQ6OWI6MDAifX1dLCAiZGVrX3Nsb3RzX21hYyI6ICJtQWloUnhldzE2V09LdmJhcW5xMzVIeGkyUmhSSkdzUXkrZ2RFdjE4RkJBPSJ9LCAiYWVhZF9iaW5kaW5nIjogdHJ1ZSwgInhvcl9tb2RlIjogImluZGVwZW5kZW50IiwgImVuY3J5cHRlZF9hdCI6ICIyMDI2LTA5LTE4VDExOjMyOjUyWiJ9
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `slot.kek` | `58fd15a292273164c3823833eb8303ce3307d6bca23edd6db4b2aab35ee32dbd` |
| `slot.wrap_key` | `1e24b845403935e6da6da5acd752df06fee8642aa80235c9adb59bafbe983289` |
| `envelope.dek` | `9750e53baee138fc2604e27b79a0b9a400df4a92e471d6e552cbb2139c6919ca` |
| `aad_len` | `200` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.45 recipient mode (mode asymmetric, v7), wrap_version 3 (B-55)
File: `openssl_encrypt/unittests/testfiles/format_spec/v7_recipient_wrap3.enc`; password `(not used)`; size 9125 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 7,
 "mode": "asymmetric",
 "derivation_config": {
  "salt": "XtswVdQByAFnE3GcOitQMw==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 64,
    "r": 1,
    "p": 1,
    "rounds": 1
   }
  }
 },
 "asymmetric": {
  "recipients": [
   {
    "key_id": "c3:88:78:60:54:df:ee:97:07:c3:3a:4f:ae:ce:e0:95:dd:3b:ba:d6:0d:4c:43:84:2e:68:d0:8d:99:1d:9b:00",
    "kem_algorithm": "ML-KEM-768",
    "encapsulated_key": "<b64, 1088 bytes>",
    "encrypted_password": "rTBRizKBMFgvJmGBqTFgyMqE8ZZEByWC2I650sIhVjyihL+++x9oHVGEx8xrBw6gsfrhWSI32+qx2Ozc",
    "wrap_version": 3
   }
  ],
  "sender": {
   "key_id": "3e:c7:86:65:d5:04:4a:55:f1:35:ce:0c:f1:d3:da:49:94:d2:0e:04:6a:f4:15:88:e4:45:23:32:d1:1a:c2:5c",
   "sig_algorithm": "ML-DSA-65"
  }
 },
 "hashes": {
  "encrypted_hash": "2fd8326648f0c6a164d6d1cdadac378e113fc066c6f0275956767e82c36de411"
 },
 "encryption": {
  "algorithm": "aes-gcm",
  "encryption_data": "aes-gcm"
 },
 "signature": {
  "algorithm": "ML-DSA-65",
  "value": "<b64, 3293 bytes>"
 }
}
```
Literal header: 9024 bytes of Base64 (embedded key material); take it from the file.

Intermediate values (hex):

| value | bytes |
|---|---|
| `recipient.canon_len` | `2274` |
| `recipient.wrap_info` | `6f70656e73736c5f656e63727970742e70617373776f72645f777261702e76337c4d4c2d4b454d2d3736387c63743db28cace18d87f84d0e3b0158089c60a64554f4b065ab656d61821415f22c38c1` |
| `recipient.bulk_password` | `6a63cd204632d6c814687944520b2cc1076fd00b96a3983e494b0b0ead5f650e` |
| `acc0` | `c603666791105b5130a4f7047d44884e3e011bbe6449833091e0251eb781b3e9` |
| `acc.sha256` | `171001ecf03d0282fdba535bc6852d8bd8c5cf5802010f1fac3f724322632c4a` |
| `acc.scrypt` | `ebce70067dde0f8954ca416508ace631e1ef19ae9a6c025847d9aad341ea9c79` |
| `K` | `ebce70067dde0f8954ca416508ace631e1ef19ae9a6c025847d9aad341ea9c79` |
| `recipient.dk` | `36383577426e336544346c55796b466c434b7a6d4d6548764761366162414a5952396d71303048716e486b3d` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.46 envelope file unlocked through its shamir recovery slot (2-of-3, shares 1 and 3; written by 1.5.x)
File: `openssl_encrypt/unittests/testfiles/format_spec/corpus/recovery_slots/shamir.enc`; password `wrong-password`; size 1381 bytes. Recovery slot `shamir`.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 10,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "K6RjY6AKfVCA3sMfylkkvw==",
  "hash_config": {
   "sha256": {
    "rounds": 100
   }
  },
  "kdf_config": {}
 },
 "hashes": {
  "original_hash": "3d8127ae56575d6b8f3687d16bae4059f50266978daec1ccc16015b57886ec88"
 },
 "encryption": {
  "cascade": false,
  "algorithm": "aes-gcm",
  "encryption_data": "aes-gcm",
  "pq_security_bits": 128,
  "wrapped_dek": "lQzgJ8SFHFWqrZjyA32k+v/Tid+oaO/qMkFx+eqN4RYSi6Guw8a1tdaQegLpbswEC9TeXSA+RhFCkRtF",
  "dek_slots": [
   {
    "id": "shamir-0",
    "type": "shamir",
    "wrap": "DwX/0Ia55DX6NqhZnsykMWTAJ9ve6y34SvMj3Q5tHhddDrRXuabQH4d9/3iF59D6d8wOFx3PSc0vohG1",
    "params": {
     "salt": "8b7UUlatXxHbtUoBdbQzYg==",
     "shamir": {
      "threshold": 2,
      "num_shares": 3
     }
    }
   }
  ],
  "dek_slots_mac": "2hfZbi1yYXTZoIf4bq6iqXQrLLc/61FFH6aw4ACgxh0="
 },
 "aead_binding": true
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDEwLCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiSzZSalk2QUtmVkNBM3NNZnlsa2t2dz09IiwgImhhc2hfY29uZmlnIjogeyJzaGEyNTYiOiB7InJvdW5kcyI6IDEwMH0sICJzaGE1MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yNTYiOiB7InJvdW5kcyI6IDB9LCAic2hhM181MTIiOiB7InJvdW5kcyI6IDB9LCAiYmxha2UyYiI6IHsicm91bmRzIjogMH19LCAia2RmX2NvbmZpZyI6IHt9fSwgImhhc2hlcyI6IHsib3JpZ2luYWxfaGFzaCI6ICIzZDgxMjdhZTU2NTc1ZDZiOGYzNjg3ZDE2YmFlNDA1OWY1MDI2Njk3OGRhZWMxY2NjMTYwMTViNTc4ODZlYzg4In0sICJlbmNyeXB0aW9uIjogeyJjYXNjYWRlIjogZmFsc2UsICJhbGdvcml0aG0iOiAiYWVzLWdjbSIsICJlbmNyeXB0aW9uX2RhdGEiOiAiYWVzLWdjbSIsICJwcV9zZWN1cml0eV9iaXRzIjogMTI4LCAid3JhcHBlZF9kZWsiOiAibFF6Z0o4U0ZIRldxclpqeUEzMmsrdi9UaWQrb2FPL3FNa0Z4K2VxTjRSWVNpNkd1dzhhMXRkYVFlZ0xwYnN3RUM5VGVYU0ErUmhGQ2tSdEYiLCAiZGVrX3Nsb3RzIjogW3siaWQiOiAic2hhbWlyLTAiLCAidHlwZSI6ICJzaGFtaXIiLCAid3JhcCI6ICJEd1gvMElhNTVEWDZOcWhabnN5a01XVEFKOXZlNnkzNFN2TWozUTV0SGhkZERyUlh1YWJRSDRkOS8zaUY1OUQ2ZDh3T0Z4M1BTYzB2b2hHMSIsICJwYXJhbXMiOiB7InNhbHQiOiAiOGI3VVVsYXRYeEhidFVvQmRiUXpZZz09IiwgInNoYW1pciI6IHsidGhyZXNob2xkIjogMiwgIm51bV9zaGFyZXMiOiAzfX19XSwgImRla19zbG90c19tYWMiOiAiMmhmWmJpMXlZWFRab0lmNGJxNmlxWFFyTExjLzYxRkZINmF3NEFDZ3hoMD0ifSwgImFlYWRfYmluZGluZyI6IHRydWUsICJlbmNyeXB0ZWRfYXQiOiAiMjAyNi0wNi0yNVQxMzo1ODozNloifQ==
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `slot.shamir_secret` | `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` |
| `slot.kek` | `cb29f490047dc6029493f2d4f0a450f143c9053ba2be9c624a632fc5809c5dee` |
| `slot.wrap_key` | `b3831aeac49818b1542c47eb8f6e3d7d6973fbcd457ac419c4bd9ed085786316` |
| `envelope.dek` | `302b8916a70c46396df7bc9661a02928726b196fd168563da392e95dc0e9b528` |
| `aad_len` | `296` |

Plaintext (61 bytes): `b'recovery-slots golden fixture: format pinned across releases\n'`; SHA-256 `3d8127ae56575d6b8f3687d16bae4059f50266978daec1ccc16015b57886ec88`.

### 13.47 v10, XChaCha20-Poly1305 nonce format 1 (legacy; sha3_512, blake3, argon2, randomx)
File: `openssl_encrypt/unittests/testfiles/xchacha_legacy/oneshot_xchacha_legacy.bin`; password `1234`; size 1257 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 10,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "C2VpCuyXXVfuZGVXYWAV/A==",
  "hash_config": {
   "sha3_512": {
    "rounds": 10000
   },
   "blake3": {
    "rounds": 10000
   }
  },
  "kdf_config": {
   "argon2": {
    "enabled": true,
    "time_cost": 3,
    "memory_cost": 65536,
    "parallelism": 4,
    "hash_len": 32,
    "type": 2,
    "rounds": 10
   },
   "randomx": {
    "enabled": true,
    "rounds": 10,
    "mode": "light",
    "height": 1,
    "hash_len": 32
   }
  }
 },
 "hashes": {
  "original_hash": "07ff2bfff2be5cc80cc5374e7807c623d16d3d8e6538f22a1dae186731ab886a"
 },
 "encryption": {
  "cascade": false,
  "algorithm": "xchacha20-poly1305",
  "encryption_data": "aes-gcm",
  "pq_security_bits": 128
 },
 "aead_binding": true
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDEwLCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiQzJWcEN1eVhYVmZ1WkdWWFlXQVYvQT09IiwgImhhc2hfY29uZmlnIjogeyJzaGE1MTIiOiB7InJvdW5kcyI6IDB9LCAic2hhMjU2IjogeyJyb3VuZHMiOiAwfSwgInNoYTNfMjU2IjogeyJyb3VuZHMiOiAwfSwgInNoYTNfNTEyIjogeyJyb3VuZHMiOiAxMDAwMH0sICJibGFrZTJiIjogeyJyb3VuZHMiOiAwfSwgImJsYWtlMyI6IHsicm91bmRzIjogMTAwMDB9LCAic2hha2UyNTYiOiB7InJvdW5kcyI6IDB9fSwgImtkZl9jb25maWciOiB7InNjcnlwdCI6IHsiZW5hYmxlZCI6IGZhbHNlfSwgImFyZ29uMiI6IHsiZW5hYmxlZCI6IHRydWUsICJ0aW1lX2Nvc3QiOiAzLCAibWVtb3J5X2Nvc3QiOiA2NTUzNiwgInBhcmFsbGVsaXNtIjogNCwgImhhc2hfbGVuIjogMzIsICJ0eXBlIjogMiwgInJvdW5kcyI6IDEwfSwgInJhbmRvbXgiOiB7ImVuYWJsZWQiOiB0cnVlLCAicm91bmRzIjogMTAsICJtb2RlIjogImxpZ2h0IiwgImhlaWdodCI6IDEsICJoYXNoX2xlbiI6IDMyfX19LCAiaGFzaGVzIjogeyJvcmlnaW5hbF9oYXNoIjogIjA3ZmYyYmZmZjJiZTVjYzgwY2M1Mzc0ZTc4MDdjNjIzZDE2ZDNkOGU2NTM4ZjIyYTFkYWUxODY3MzFhYjg4NmEifSwgImVuY3J5cHRpb24iOiB7ImNhc2NhZGUiOiBmYWxzZSwgImFsZ29yaXRobSI6ICJ4Y2hhY2hhMjAtcG9seTEzMDUiLCAiZW5jcnlwdGlvbl9kYXRhIjogImFlcy1nY20iLCAicHFfc2VjdXJpdHlfYml0cyI6IDEyOH0sICJhZWFkX2JpbmRpbmciOiB0cnVlLCAiZW5jcnlwdGVkX2F0IjogIjIwMjYtMDYtMTBUMTg6NDU6MjhaIn0=
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `0b65690aec975d57ee646557616015fc` |
| `acc0` | `4f36bc8a090344b6654ba20e663a99442d21b7fcf61a3d216dfaa456f2ede416` |
| `acc.sha3_512` | `3f690cef7d0d5934983f59e2a9f7d24ebc95ea5ecc0468b73a714ea5438d304c` |
| `acc.blake3` | `f0aa037f34bd49c481aea8b8686028c167ee8236d6d4a45eda375036da09c1e9` |
| `acc.argon2` | `6f9bccb1e5b542774b957250e6301d432f17d70b31a437b501f620803e3c18b8` |
| `acc.randomx` | `0acf8684d903490dc8f47a8ceaf8a3d394b745ccc4d87f5aa234d46e34d48cc8` |
| `K` | `ef6e7faba5061631374f2104419d7e88d94d089fdd6ec67d8c4a9a4555550d0b` |
| `key` | `ef6e7faba5061631374f2104419d7e88d94d089fdd6ec67d8c4a9a4555550d0b` |
| `aad_len` | `1140` |
| `xchacha1.rule` | `one-shot: nonce = stored[0:12] of 24, ciphertext = blob[24:]` |

Plaintext (45 bytes): `b'Legacy XChaCha fixture: pre-1.5 nonce format\n'`; SHA-256 `07ff2bfff2be5cc80cc5374e7807c623d16d3d8e6538f22a1dae186731ab886a`.

### 13.48 Pepper mixing with deterministic fake pepper bytes (derivation layer, no device)
No file: these are derivation known answers produced by calling the 1.4.x derivation functions with an injected pepper (`testfiles/format_spec/pepper_kat.json`). Password `spec-vector-password`; salt `000102030405060708090a0b0c0d0e0f`; pepper (32 bytes) `202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f`; `hash_config {"sha256": {"rounds": 2}}`, `kdf_config {"scrypt": {"enabled": true, "n": 64, "r": 1, "p": 1, "rounds": 1}}`; algorithm `aes-gcm` (key = SHA256(K)).

v14 independent (§5.2: the pepper is the third TLV field of the seed):

| value | bytes |
|---|---|
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f726400000010000102030405060708090a0b0c0d0e0f00000020202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f` |
| `x` | `d6d7d80f8a6a50ce01e8ada8d8b131736472c3efe3724c27a2db0ca21926880c` |
| `cs.sha256` | `23f0ba7abcf3cd5c619d3534b29fe505` |
| `cs.scrypt` | `82d60749473bb5d902bd1b8a497f6822` |
| `C0` | `d6d7d80f8a6a50ce01e8ada8d8b131736472c3efe3724c27a2db0ca21926880c` |
| `C.sha256` | `8c49f2199c80bbc4271da1e06f43730b54944200224f2e13b50d9b5a04dd07bf` |
| `C.scrypt` | `4a550af63cef74d020125c09f953e8889ba864771b0f983d3f04d7636a7e63d5` |
| `K` | `10cb20e02a059fda06e750414ea1aaf0ab4ee598da32fa0928d2409b7785ec66` |
| `key` | `68e5684f6390e8f1b6c2cdab063622cf9b2927874008ae49ab98e36ac8f90a81` |

v13 independent (§5.2: `x = SHA256(password || pepper || salt)`):

| value | bytes |
|---|---|
| `x` | `053a2fd52e27fefb5948bf66745c879d006fa080bdd0bad0a50d872c59a741a7` |
| `C0` | `053a2fd52e27fefb5948bf66745c879d006fa080bdd0bad0a50d872c59a741a7` |
| `C.sha256` | `4d41e4a041c734125230374abfc26664a7d7caf2e2e020993c80a48e4c36f240` |
| `C.scrypt` | `c652fb8db07b87002554f0c1a0321a12857f2faad1a1cef886e8cad8bec00643` |
| `K` | `8e2930f8df9b4de92e2c78ed6bacfbeb22c745d88e9154b11f65e97aab51b5a4` |
| `key` | `f50a28b9dce442b0e9c621f03f4dc3d75b3577b01fe2b7256384fb1f1d62f599` |

v13 sequential (§5.3: the pepper is appended to the initial hash buffer, `L = 68`; the accumulator seed ignores it):

| value | bytes |
|---|---|
| `acc0` | `a81053ef680bcd4b94256cef038bc452d021855d851e866ee4a1b37d38aa92af` |
| `acc.sha256` | `4f50b69ac6d92ee3ffbe01af4ffabf657e9bfdd24d75762ba54ab8b020e46bf2` |
| `acc.scrypt` | `c621c9889c539ef5fded8d7796b0f1b6d19eae6efd0677c64ee9cee370407f91` |
| `K` | `21612cfd32817d5d9676e037dac18a817f24d6e1356d87830f02c52e680e86cc` |
| `key` | `21612cfd32817d5d9676e037dac18a817f24d6e1356d87830f02c52e680e86cc` |

### 13.49 v9 sequential, blake2b×2 + shake256×2, no KDF, 8-byte password: an 18-byte buffer and short round keys
File: `openssl_encrypt/unittests/testfiles/format_spec/v9_seq_blake2b_shake256_shortbuf.enc`; password `short-pw`; size 549 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 9,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "gUWDENcnOeslT2JAjn/2KQ==",
  "hash_config": {
   "blake2b": {
    "rounds": 2
   },
   "shake256": {
    "rounds": 2
   }
  },
  "kdf_config": {}
 },
 "hashes": {},
 "encryption": {
  "algorithm": "aes-gcm",
  "encryption_data": "aes-gcm"
 },
 "aead_binding": true
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDksICJtb2RlIjogInN5bW1ldHJpYyIsICJkZXJpdmF0aW9uX2NvbmZpZyI6IHsic2FsdCI6ICJnVVdERU5jbk9lc2xUMkpBam4vMktRPT0iLCAiaGFzaF9jb25maWciOiB7ImJsYWtlMmIiOiB7InJvdW5kcyI6IDJ9LCAic2hha2UyNTYiOiB7InJvdW5kcyI6IDJ9fSwgImtkZl9jb25maWciOiB7fX0sICJoYXNoZXMiOiB7fSwgImVuY3J5cHRpb24iOiB7ImFsZ29yaXRobSI6ICJhZXMtZ2NtIiwgImVuY3J5cHRpb25fZGF0YSI6ICJhZXMtZ2NtIn0sICJhZWFkX2JpbmRpbmciOiB0cnVlLCAiZW5jcnlwdGVkX2F0IjogIjIwMjYtMDktMThUMTQ6MDE6NDdaIn0=
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `81458310d72739eb254f62408e7ff629` |
| `acc0` | `b22bec9773f9b3cc49a107c20f0fae7ca1a42f0f09ec030ff39e07c9d88880ed` |
| `acc.blake2b` | `c35da7eac0299ec82d3bbeff5bf2d2d04d77901a9bd13376cc7ada3bdfb97eeb` |
| `acc.shake256` | `eea8fd2e0afa78ad0241adc2cb02964986153aaae05deb0ac46f76bf4cac6a23` |
| `K` | `3e902806c5e2fdfd2aa05a8b24391df74b2e46334f3dc42b` |
| `key` | `5a898b59fefa611531fd4227c7046ea80beeae8a84a412b0b028ef8ecdc22fd4` |
| `aad_len` | `448` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.50 v14, non-ASCII password café spelled NFD (e + U+0301): a different key from §13.41 (A-8)
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_utf8_password_nfd.enc`; password `café`; size 637 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 14,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "lu/S3q977UpEr24ftgT/lg==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 64,
    "r": 1,
    "p": 1,
    "rounds": 1
   }
  }
 },
 "hashes": {},
 "encryption": {
  "algorithm": "aes-gcm",
  "encryption_data": "aes-gcm"
 },
 "aead_binding": true,
 "xor_mode": "independent"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAibHUvUzNxOTc3VXBFcjI0ZnRnVC9sZz09IiwgImhhc2hfY29uZmlnIjogeyJzaGEyNTYiOiB7InJvdW5kcyI6IDJ9fSwgImtkZl9jb25maWciOiB7InNjcnlwdCI6IHsiZW5hYmxlZCI6IHRydWUsICJuIjogNjQsICJyIjogMSwgInAiOiAxLCAicm91bmRzIjogMX19fSwgImhhc2hlcyI6IHt9LCAiZW5jcnlwdGlvbiI6IHsiYWxnb3JpdGhtIjogImFlcy1nY20iLCAiZW5jcnlwdGlvbl9kYXRhIjogImFlcy1nY20ifSwgImFlYWRfYmluZGluZyI6IHRydWUsICJ4b3JfbW9kZSI6ICJpbmRlcGVuZGVudCIsICJlbmNyeXB0ZWRfYXQiOiAiMjAyNi0wOS0xOFQxNDowMTo0NloifQ==
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `96efd2deaf7bed4a44af6e1fb604ff96` |
| `seed_tlv` | `0000000663616665cc810000001096efd2deaf7bed4a44af6e1fb604ff9600000000` |
| `x` | `95d31d59c1ae4e7d63be23b6085d55a145c720bcc5ffbba30edea6c043440879` |
| `cs.sha256` | `91591a90009862a5e14b83d3d7ef6e02` |
| `cs.scrypt` | `c2c3d03745d5bbcc15dc68ac94922021` |
| `C0` | `95d31d59c1ae4e7d63be23b6085d55a145c720bcc5ffbba30edea6c043440879` |
| `C.sha256` | `2e8e0165ff1a92d4aeba59b11dab0026834742756f7924fae377d371d3f0ed0f` |
| `C.scrypt` | `2db99d8b922b785703b1795d2b5c0353b62a83c0989c53760afedd796e9cc4a1` |
| `K` | `96e481b7ac9fa4feceb5035a3eaa56d470aae109321acc2fe757a8c8fe2821d7` |
| `key` | `7616e792544d1ac4e9b4682f717faf0b00ba005ed51ef2ea7b1e9d182caf7b0e` |
| `aad_len` | `536` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.51 v14, Threefish-512-CTR + Poly1305, 300-byte plaintext crossing four block boundaries (HF-3)
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_threefish512_multiblock.enc`; password `spec-vector-password`; size 1009 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 14,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "yzDzl0Cj0hmh6L/foBZ0gg==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 64,
    "r": 1,
    "p": 1,
    "rounds": 1
   }
  }
 },
 "hashes": {},
 "encryption": {
  "algorithm": "threefish-512",
  "encryption_data": "aes-gcm"
 },
 "aead_binding": true,
 "xor_mode": "independent"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAieXpEemwwQ2owaG1oNkwvZm9CWjBnZz09IiwgImhhc2hfY29uZmlnIjogeyJzaGEyNTYiOiB7InJvdW5kcyI6IDJ9fSwgImtkZl9jb25maWciOiB7InNjcnlwdCI6IHsiZW5hYmxlZCI6IHRydWUsICJuIjogNjQsICJyIjogMSwgInAiOiAxLCAicm91bmRzIjogMX19fSwgImhhc2hlcyI6IHt9LCAiZW5jcnlwdGlvbiI6IHsiYWxnb3JpdGhtIjogInRocmVlZmlzaC01MTIiLCAiZW5jcnlwdGlvbl9kYXRhIjogImFlcy1nY20ifSwgImFlYWRfYmluZGluZyI6IHRydWUsICJ4b3JfbW9kZSI6ICJpbmRlcGVuZGVudCIsICJlbmNyeXB0ZWRfYXQiOiAiMjAyNi0wOS0xOFQxNDowMTo0NloifQ==
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `cb30f39740a3d219a1e8bfdfa0167482` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f726400000010cb30f39740a3d219a1e8bfdfa016748200000000` |
| `x` | `f5759fc19a8766408e6a86ae06f90104aa6c6c604190097bda5463be0c9eb5c1` |
| `cs.sha256` | `25cf1427e46c9ee70af67fa2c2dd42f3` |
| `cs.scrypt` | `675124978a956aa59059d39e85ca6f7e` |
| `C0` | `a5f58504befd3852765d9c643517183bac11ff91e26801630015dacf224157e7410e442992e7ec292f4166b3e67fb15db20b7a186b3262102532e9d14207755b` |
| `C.sha256` | `e857c7c5c18c09454c6209bb80ba794e2c5455db266ce00a97222ecab7b7d11c6c0dd2cfd190b9b60238374d7e3716059c42b01735ba4e690d52d09525bc74ac` |
| `C.scrypt` | `5bdc6b49d51fb36d990d43936a3e14f2b560bf76a31e7cd08ba3169a30ed726f27788ab8c6165f6e2e78ad991177e00d91082fc5424ffe05a88a0ef5fa586b4f` |
| `K` | `167e2988aa6e827aa332d64cdf9375873525153c671a9db91c94e29fa51bf4940a7b1c5e85610af10301fc67893f4755bf41e5ca1cc7d27c80ea37b19de36ab8` |
| `key` | `b77de98aa561ae92a055620b40d7619a5dd09eaa7eeeb39241892901d620fc9d916424f2af4b3c0edee382cf0cf6d9139aa6caf122bb17c3f254c721925233db` |
| `aad_len` | `544` |
| `threefish.nonce` | `b24bf1ca5344fce78c3fca2c362e2190730ccf75e7b319f71b8c9f0e0d966797` |
| `threefish.ciphertext` | `d866044bb64733aafd1779c3ae1ccb1bce60da839737d1eb3fdaef8bb1b5bfd84312bf2faf14fcbd10feae544eaccd36587e3977348fe88709b9890a73bf6f536b5244392c0471ef01ea0303ca7f9eb42dcee754dbeaa3b7d88be9a0d9e8f4c1f3d13a66c66307bd542b88b259a3ae207ab0fd1fe9c9d443b294cd458fc31b66280dfd79d5ee261555faaa7dd2b8acf46aaca1a3224a8fa9ce87eb6a2a494872b97f99b507a66da3928d50b5f157c0b7c8da93ea845af65ba34cd280051473ae58c96b1e22b79010f003ff2df007809a0ea27d20eb6ee95a32934aa0dd8c2f07ce7810d72c82b37439836493e8c134ffea87a4ae1c752df7543aeda309ea27851bcaec470d74eba20dcfa6a72bcd207ea235469dbc35d6b59e3bd06554a48b64ca2bcccda9d3bfdee23f82ab` |
| `threefish.tag` | `84e6b4b41bdc312bc8eecff4fe4ccf75` |
| `threefish.poly_key` | `03a2e9ed5f88582563ecfec8443fb63fa72886f439c61a4cd547109b6ded6bf6` |
| `threefish.counter0` | `730ccf75e7b319f71b8c9f0e0d966797000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000` |
| `threefish.keystream0` | `b7166125c5345ff598791ab1d76cbf3b882f88ced663ff865bfa82feddc1d6f5217ed04cc434a8d5629bcb3227dfa5162e1b5a035bfdc4a765d0e76f538f5f69` |
| `threefish.counter1` | `730ccf75e7b319f71b8c9f0e0d966797010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000` |
| `threefish.keystream1` | `4b3136565f77188166ca616fa51cf5944fa1923abf8bd1debdf8c7aab69891af80a25639a30d64cf2d5bfc921fecfc6d3be4d3728de9b936dee0a468edaf7405` |

Plaintext (300 bytes): `b'openssl_encrypt FORMAT.md multi-block Threefish vector, line 00: crossing block boundaries.\nopenssl_encrypt FORMAT.md multi-block Threefish vector, line 01: crossing block boundaries.\nopenssl_encrypt FORMAT.md multi-block Threefish vector, line 02: crossing block boundaries.\nEND.....................'`; SHA-256 `1a2085c3b5fb25199f4a0bcd4a6dc1757fa73920b06a76d4e4c1d183ac4dfd97`.

### 13.52 v14, Threefish-1024-CTR + Poly1305, 300-byte plaintext crossing two block boundaries (HF-3)
File: `openssl_encrypt/unittests/testfiles/format_spec/v14_threefish1024_multiblock.enc`; password `spec-vector-password`; size 1053 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 14,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "94uX9xWqVJkm3UdLvdlUrg==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 64,
    "r": 1,
    "p": 1,
    "rounds": 1
   }
  }
 },
 "hashes": {},
 "encryption": {
  "algorithm": "threefish-1024",
  "encryption_data": "aes-gcm"
 },
 "aead_binding": true,
 "xor_mode": "independent"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiOTR1WDl4V3FWSmttM1VkTHZkbFVyZz09IiwgImhhc2hfY29uZmlnIjogeyJzaGEyNTYiOiB7InJvdW5kcyI6IDJ9fSwgImtkZl9jb25maWciOiB7InNjcnlwdCI6IHsiZW5hYmxlZCI6IHRydWUsICJuIjogNjQsICJyIjogMSwgInAiOiAxLCAicm91bmRzIjogMX19fSwgImhhc2hlcyI6IHt9LCAiZW5jcnlwdGlvbiI6IHsiYWxnb3JpdGhtIjogInRocmVlZmlzaC0xMDI0IiwgImVuY3J5cHRpb25fZGF0YSI6ICJhZXMtZ2NtIn0sICJhZWFkX2JpbmRpbmciOiB0cnVlLCAieG9yX21vZGUiOiAiaW5kZXBlbmRlbnQiLCAiZW5jcnlwdGVkX2F0IjogIjIwMjYtMDktMThUMTQ6MDE6NDZaIn0=
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `f78b97f715aa549926dd474bbdd954ae` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f726400000010f78b97f715aa549926dd474bbdd954ae00000000` |
| `x` | `762feb24d569ebe0f6458644c11529d41e3988ff4c6153b5c4df48687342bc90` |
| `cs.sha256` | `36353aaae9aa31507478461d660c067a` |
| `cs.scrypt` | `d7104532aa005b28a3dfc3c054bfbe09` |
| `C0` | `ca052d2017d5726e9d3025e4c2940ab51838f2df64b1ee7c278aa41b15aad426ae0c7c4f8c2127029e5071ee19206f464bdbb2b45ef2f6192c37146bb8aae63a0c1e516d1cde570bd70db70814829f5872a3958228fa5051629d1a429b86335212655e9cff239c30b9eb533b04c767d428f147beba7c4622fc20b65319fe09e7` |
| `C.sha256` | `f22134b934b324e9d16a3d38e8b66c7fccbd312273f06a256f94b9eb51fdc10fc4563bfaf0cf4c1960c791d80b42abf893cc7117e12eac1d86957b8183bd9d72ea2930890200181fcace954b1afc4cfe561ba2054ff7b27a462c403cc7ca73cc8642d7f2756515c61a02fc3b634294f53959ffdb62d90a4a46cfccc5e400eddb` |
| `C.scrypt` | `d88ebe2a9d85892a7430f7a6d459615f11c2e1a5d04b13d802483beef06f2a3f542bd0462df8a6085f29a9489afc59d2ffe9ddcf34a63c290dfbbccdcf86add28d477f72a94ed8123d4f89b4a355098a7f12fa7a31e8f37dc61920354830b4144cb607ae327adc3dec88687ffa9529c20f84c98e62dda86a6f4e2a496051d15b` |
| `K` | `e0aaa7b3bee3dfad386aef7afe7b0795c5472258c70a97814a56261eb4383f163e7197f35116cd13a1be497e889e9d6c27fe1e6c8b7a662da759d327f491d69a6b701e96b7909706208cabf7ad2bda2c5baacdfd56e51156e2a87a4b147cf48ad8918ec0b83c55cb4f61c77f9d10dae31e2c71ebba78e402d5a150df9daf3567` |
| `key` | `257df065cd340239a0da393fda60167a2686f3c0baea1dee47789550c5c7e0e6cca5e552e26560f419bdaf600d9577ccf24ffb66f5894bc2b7f04b385f8fdd4ed3acee07526055c41f33950c619ac73101951f9331284ccdb35e8d4af177d390b3f11e19c73c60bb755db8aa09832723cb377b0a810d4bf37c8909ff810614f9` |
| `aad_len` | `544` |
| `threefish.nonce` | `c224317f8fd92aadfeaa123bb7abcd3d1e36a6e7e19fc352bd1c49dba6320357a8265d87862b9279dccaf22f5ed05e6144bb91ea68c2a5844964e7323061bc89` |
| `threefish.ciphertext` | `977c4dcd0d444cf25dbab154f4a7e8843c3e2501a887360e0eb2e250e35c9b03bfa62ce837d361d56f22e1cd438e3b9ec56f8780447539cf888ac511b1c04f90c4147238d9dcec9ea16126474d2665d828d2887951a6f1925018f637dd9eef1dcc80442900596b50de90b2106163ba0b7ab679b0d4aa336760999d64d6d97ebb3256d89c19f30f9ba8859dc87060647d6ba87eb4aad6001a3255d076a4c6d8eb302611b87b106661134e3fdb96775b4b104b3f71c1e2d1d303434b05f3f4afde10938abd27d07d8d29310333ad06ede1ef72109eed4639d1e81c970e8b15c25bd855ca7eecdace395dd19fb72c6283caaeca905b77ea4be64f4d7d2030b07a5f5167c5d287382ae7fae578abfc78c815d5f3e6a7a4813ae257f24076ab77358bbf762e35bf3c5094961c4a65` |
| `threefish.tag` | `c8e4324198f1f88db67b8fea75ba1159` |
| `threefish.poly_key` | `3d27a8134bc00ec0e137af0bbfecb125ab763605d002fc1f5b43360382171807` |
| `threefish.counter0` | `1e36a6e7e19fc352bd1c49dba6320357a8265d87862b9279dccaf22f5ed05e6144bb91ea68c2a5844964e7323061bc890000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000` |
| `threefish.keystream0` | `f80c28a37e3720ad38d4d2268dd79ca47a71774ce9d318636a928f258f28f22eddca438b5cf335bd1d4784ab2afd53beb30ae4f42b0715efe4e3ab7491f07faae4770057aaaf85f0c641442b22450ef84abdfd1735c783fb356bd83db2ee8a73bff3287665370822a7e0c630272ce8463be257ddb08a5e120cedf449b4b511d8` |
| `threefish.counter1` | `1e36a6e7e19fc352bd1c49dba6320357a8265d87862b9279dccaf22f5ed05e6144bb91ea68c2a5844964e7323061bc890100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000` |
| `threefish.keystream1` | `59768cf46b966afdc1f6f5e80605070904da5294c6bf6e7f1265e14c84a5aa84435578d61c30040d7c2d54fbf4182e25742a4d18a491ffd96c332e6b8087c38175fde9cf5ea009ad6f7e517eec52c38c8b527deb813250fc8a70f86de0359633aa30af1885a9a6192bb4fcc34310afeac2a3fe3e57da79dc6f2e0f4f43c31331` |

Plaintext (300 bytes): `b'openssl_encrypt FORMAT.md multi-block Threefish vector, line 00: crossing block boundaries.\nopenssl_encrypt FORMAT.md multi-block Threefish vector, line 01: crossing block boundaries.\nopenssl_encrypt FORMAT.md multi-block Threefish vector, line 02: crossing block boundaries.\nEND.....................'`; SHA-256 `1a2085c3b5fb25199f4a0bcd4a6dc1757fa73920b06a76d4e4c1d183ac4dfd97`.

### 13.53 v9 (1.2-era tool), XChaCha20-Poly1305 construction 1-S: the first 12 of 24 stored nonce bytes; RandomX-free (HF-4)
File: `openssl_encrypt/unittests/testfiles/format_spec/corpus/v12/test_v12_xchacha20-poly1305_sha512=2_scrypt=2.txt`; password `1234`; size 1594 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 9,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "UqL1uI7vZtfTL0ePuzh7XA==",
  "hash_config": {
   "sha512": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 16384,
    "r": 8,
    "p": 1,
    "rounds": 2
   },
   "hkdf": {
    "enabled": false,
    "rounds": 1,
    "algorithm": "sha256",
    "info": "openssl_encrypt_hkdf"
   }
  }
 },
 "hashes": {
  "original_hash": "d2a84f4b8b650937ec8f73cd8be2c74add5a911ba64df27458ed8229da804a26"
 },
 "encryption": {
  "algorithm": "xchacha20-poly1305",
  "encryption_data": "chacha20-poly1305"
 },
 "aead_binding": true
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDksICJtb2RlIjogInN5bW1ldHJpYyIsICJkZXJpdmF0aW9uX2NvbmZpZyI6IHsic2FsdCI6ICJVcUwxdUk3dlp0ZlRMMGVQdXpoN1hBPT0iLCAiaGFzaF9jb25maWciOiB7InNoYTUxMiI6IHsicm91bmRzIjogMn0sICJzaGEzODQiOiB7InJvdW5kcyI6IDB9LCAic2hhMjU2IjogeyJyb3VuZHMiOiAwfSwgInNoYTIyNCI6IHsicm91bmRzIjogMH0sICJzaGEzXzUxMiI6IHsicm91bmRzIjogMH0sICJzaGEzXzM4NCI6IHsicm91bmRzIjogMH0sICJzaGEzXzI1NiI6IHsicm91bmRzIjogMH0sICJzaGEzXzIyNCI6IHsicm91bmRzIjogMH0sICJibGFrZTJiIjogeyJyb3VuZHMiOiAwfSwgImJsYWtlMyI6IHsicm91bmRzIjogMH0sICJzaGFrZTI1NiI6IHsicm91bmRzIjogMH0sICJzaGFrZTEyOCI6IHsicm91bmRzIjogMH19LCAia2RmX2NvbmZpZyI6IHsic2NyeXB0IjogeyJlbmFibGVkIjogdHJ1ZSwgIm4iOiAxNjM4NCwgInIiOiA4LCAicCI6IDEsICJyb3VuZHMiOiAyfSwgImFyZ29uMiI6IHsiZW5hYmxlZCI6IGZhbHNlLCAidGltZV9jb3N0IjogMywgIm1lbW9yeV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJoYXNoX2xlbiI6IDMyLCAidHlwZSI6IDIsICJyb3VuZHMiOiAwfSwgImJhbGxvb24iOiB7ImVuYWJsZWQiOiBmYWxzZSwgInRpbWVfY29zdCI6IDMsICJzcGFjZV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJyb3VuZHMiOiAwfSwgImhrZGYiOiB7ImVuYWJsZWQiOiBmYWxzZSwgInJvdW5kcyI6IDEsICJhbGdvcml0aG0iOiAic2hhMjU2IiwgImluZm8iOiAib3BlbnNzbF9lbmNyeXB0X2hrZGYifSwgInJhbmRvbXgiOiB7ImVuYWJsZWQiOiBmYWxzZSwgInJvdW5kcyI6IDAsICJtb2RlIjogImxpZ2h0IiwgImhlaWdodCI6IDEsICJoYXNoX2xlbiI6IDMyfX19LCAiaGFzaGVzIjogeyJvcmlnaW5hbF9oYXNoIjogImQyYTg0ZjRiOGI2NTA5MzdlYzhmNzNjZDhiZTJjNzRhZGQ1YTkxMWJhNjRkZjI3NDU4ZWQ4MjI5ZGE4MDRhMjYifSwgImVuY3J5cHRpb24iOiB7ImFsZ29yaXRobSI6ICJ4Y2hhY2hhMjAtcG9seTEzMDUiLCAiZW5jcnlwdGlvbl9kYXRhIjogImNoYWNoYTIwLXBvbHkxMzA1In0sICJhZWFkX2JpbmRpbmciOiB0cnVlfQ==
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `52a2f5b88eef66d7d32f478fbb387b5c` |
| `acc0` | `534e7bdb6fa06ce47e1717ad818be96628d5038548ae66a996d84ea571ac6e9d` |
| `acc.sha512` | `54f98a6c4848f9b84d37f169584e21238a9c218bac5f635d352eaf517e089509` |
| `acc.scrypt` | `ef93b72fd5d63854073c5def8e13f06e6e8bc2ac3d7a30b3781239155d4229a3` |
| `K` | `ef93b72fd5d63854073c5def8e13f06e6e8bc2ac3d7a30b3781239155d4229a3` |
| `key` | `ef93b72fd5d63854073c5def8e13f06e6e8bc2ac3d7a30b3781239155d4229a3` |
| `aad_len` | `1520` |
| `xchacha1.rule` | `one-shot: nonce = stored[0:12] of 24, ciphertext = blob[24:]` |

Plaintext (12 bytes): `b'Hello World\n'`; SHA-256 `d2a84f4b8b650937ec8f73cd8be2c74add5a911ba64df27458ed8229da804a26`.

### 13.54 v9 cascade with alias names aes-gcm and aes-siv and an XChaCha layer (constructions 1-C; AES-SIV layer without a stored nonce); RandomX-free (A-4, HF-6)
File: `openssl_encrypt/unittests/testfiles/format_spec/corpus/v12/test_v12_cascade~aes-gcm~aes-siv~xchacha20-poly1305_blake2b=2_argon2=2.txt`; password `1234`; size 2098 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 9,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "K2Df+ZxCZFzdfT3kmJ+Gtg==",
  "hash_config": {
   "blake2b": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "argon2": {
    "enabled": true,
    "time_cost": 3,
    "memory_cost": 65536,
    "parallelism": 4,
    "hash_len": 32,
    "type": 2,
    "rounds": 2
   },
   "hkdf": {
    "enabled": false,
    "rounds": 1,
    "algorithm": "sha256",
    "info": "openssl_encrypt_hkdf"
   }
  }
 },
 "hashes": {
  "original_hash": "d2a84f4b8b650937ec8f73cd8be2c74add5a911ba64df27458ed8229da804a26"
 },
 "encryption": {
  "cascade": true,
  "cipher_chain": [
   "aes-gcm",
   "aes-siv",
   "xchacha20-poly1305"
  ],
  "hkdf_hash": "sha256",
  "cascade_salt": "0EF+seOiOugEBb5KdD1D4l75qLCeebKFQQujm7KtZ68=",
  "layer_info": [
   {
    "cipher": "aes-256-gcm",
    "key_size": 32,
    "tag_size": 16
   },
   {
    "cipher": "aes-256-siv",
    "key_size": 64,
    "tag_size": 16
   },
   {
    "cipher": "xchacha20-poly1305",
    "key_size": 32,
    "tag_size": 16
   }
  ],
  "total_overhead": 48,
  "pq_security_bits": 128
 },
 "aead_binding": true
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDksICJtb2RlIjogInN5bW1ldHJpYyIsICJkZXJpdmF0aW9uX2NvbmZpZyI6IHsic2FsdCI6ICJLMkRmK1p4Q1pGemRmVDNrbUorR3RnPT0iLCAiaGFzaF9jb25maWciOiB7InNoYTUxMiI6IHsicm91bmRzIjogMH0sICJzaGEzODQiOiB7InJvdW5kcyI6IDB9LCAic2hhMjU2IjogeyJyb3VuZHMiOiAwfSwgInNoYTIyNCI6IHsicm91bmRzIjogMH0sICJzaGEzXzUxMiI6IHsicm91bmRzIjogMH0sICJzaGEzXzM4NCI6IHsicm91bmRzIjogMH0sICJzaGEzXzI1NiI6IHsicm91bmRzIjogMH0sICJzaGEzXzIyNCI6IHsicm91bmRzIjogMH0sICJibGFrZTJiIjogeyJyb3VuZHMiOiAyfSwgImJsYWtlMyI6IHsicm91bmRzIjogMH0sICJzaGFrZTI1NiI6IHsicm91bmRzIjogMH0sICJzaGFrZTEyOCI6IHsicm91bmRzIjogMH19LCAia2RmX2NvbmZpZyI6IHsic2NyeXB0IjogeyJlbmFibGVkIjogZmFsc2UsICJuIjogMTYzODQsICJyIjogOCwgInAiOiAxLCAicm91bmRzIjogMH0sICJhcmdvbjIiOiB7ImVuYWJsZWQiOiB0cnVlLCAidGltZV9jb3N0IjogMywgIm1lbW9yeV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJoYXNoX2xlbiI6IDMyLCAidHlwZSI6IDIsICJyb3VuZHMiOiAyfSwgImJhbGxvb24iOiB7ImVuYWJsZWQiOiBmYWxzZSwgInRpbWVfY29zdCI6IDMsICJzcGFjZV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJyb3VuZHMiOiAwfSwgImhrZGYiOiB7ImVuYWJsZWQiOiBmYWxzZSwgInJvdW5kcyI6IDEsICJhbGdvcml0aG0iOiAic2hhMjU2IiwgImluZm8iOiAib3BlbnNzbF9lbmNyeXB0X2hrZGYifSwgInJhbmRvbXgiOiB7ImVuYWJsZWQiOiBmYWxzZSwgInJvdW5kcyI6IDAsICJtb2RlIjogImxpZ2h0IiwgImhlaWdodCI6IDEsICJoYXNoX2xlbiI6IDMyfX19LCAiaGFzaGVzIjogeyJvcmlnaW5hbF9oYXNoIjogImQyYTg0ZjRiOGI2NTA5MzdlYzhmNzNjZDhiZTJjNzRhZGQ1YTkxMWJhNjRkZjI3NDU4ZWQ4MjI5ZGE4MDRhMjYifSwgImVuY3J5cHRpb24iOiB7ImNhc2NhZGUiOiB0cnVlLCAiY2lwaGVyX2NoYWluIjogWyJhZXMtZ2NtIiwgImFlcy1zaXYiLCAieGNoYWNoYTIwLXBvbHkxMzA1Il0sICJoa2RmX2hhc2giOiAic2hhMjU2IiwgImNhc2NhZGVfc2FsdCI6ICIwRUYrc2VPaU91Z0VCYjVLZEQxRDRsNzVxTENlZWJLRlFRdWptN0t0WjY4PSIsICJsYXllcl9pbmZvIjogW3siY2lwaGVyIjogImFlcy0yNTYtZ2NtIiwgImtleV9zaXplIjogMzIsICJ0YWdfc2l6ZSI6IDE2fSwgeyJjaXBoZXIiOiAiYWVzLTI1Ni1zaXYiLCAia2V5X3NpemUiOiA2NCwgInRhZ19zaXplIjogMTZ9LCB7ImNpcGhlciI6ICJ4Y2hhY2hhMjAtcG9seTEzMDUiLCAia2V5X3NpemUiOiAzMiwgInRhZ19zaXplIjogMTZ9XSwgInRvdGFsX292ZXJoZWFkIjogNDgsICJwcV9zZWN1cml0eV9iaXRzIjogMTI4fSwgImFlYWRfYmluZGluZyI6IHRydWV9
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `2b60dff99c42645cdd7d3de4989f86b6` |
| `acc0` | `ba5bffd75617b34e2c8d87df5ece518359b68cbf5be3390e7166c8d14455c6a4` |
| `acc.blake2b` | `4d52e6a1725d8d32a00e83af7c89a5ee3b5a4a425ceb53cef7e6e0b91ecbce77` |
| `acc.argon2` | `4b3bcc5804823805dc1336214e7a23914ba3e6bd8b5f7ff82be03047e5b71805` |
| `K` | `4b3bcc5804823805dc1336214e7a23914ba3e6bd8b5f7ff82be03047e5b71805` |
| `key` | `4b3bcc5804823805dc1336214e7a23914ba3e6bd8b5f7ff82be03047e5b71805` |
| `aad_len` | `1968` |
| `cascade.layer0.key` | `5f2e5b2b1e123a289e9dd069994fa5cfdf4da25ce5b11565a0ac51cfe57277be` |
| `cascade.layer0.salt` | `d0417eb1e3a23ae80405be4a743d43e25ef9a8b09e79b285410ba39bb2ad67af` |
| `cascade.layer1.key` | `d6e81763cd6bcf7a61d43d48cd07909985a3ca3f71b34cee7e17e04c9113bafd9de61bf8f7884d100ef1f8a631035d49b7151ca208152732af8938746f3912b9` |
| `cascade.layer1.salt` | `d0417eb1e3a23ae80405be4a743d43e25ef9a8b09e79b285410ba39bb2ad67af` |
| `cascade.layer2.key` | `5deb0ac2ba98b69c8c02663ba1c4dd47b6f1fbba91218124bc00ca47c594c612` |
| `cascade.layer2.salt` | `d0417eb1e3a23ae80405be4a743d43e25ef9a8b09e79b285410ba39bb2ad67af` |
| `xchacha1.rule` | `cascade layer: HKDF(ikm=key, salt=nonce[0:16], info=nonce[16:24])` |

Plaintext (12 bytes): `b'Hello World\n'`; SHA-256 `d2a84f4b8b650937ec8f73cd8be2c74add5a911ba64df27458ed8229da804a26`.

### 13.55 v9 sequential, AES-SIV with a scrypt stage: the 32-byte chain output is the AES-SIV key (HF-7)
File: `openssl_encrypt/unittests/testfiles/format_spec/v9_seq_aessiv_scrypt.enc`; password `spec-vector-password`; size 601 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 9,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "/QE3Y6vLFzN78A90CVV7qw==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 64,
    "r": 1,
    "p": 1,
    "rounds": 1
   }
  }
 },
 "hashes": {},
 "encryption": {
  "algorithm": "aes-siv",
  "encryption_data": "aes-gcm"
 },
 "aead_binding": true
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDksICJtb2RlIjogInN5bW1ldHJpYyIsICJkZXJpdmF0aW9uX2NvbmZpZyI6IHsic2FsdCI6ICIvUUUzWTZ2TEZ6Tjc4QTkwQ1ZWN3F3PT0iLCAiaGFzaF9jb25maWciOiB7InNoYTI1NiI6IHsicm91bmRzIjogMn19LCAia2RmX2NvbmZpZyI6IHsic2NyeXB0IjogeyJlbmFibGVkIjogdHJ1ZSwgIm4iOiA2NCwgInIiOiAxLCAicCI6IDEsICJyb3VuZHMiOiAxfX19LCAiaGFzaGVzIjoge30sICJlbmNyeXB0aW9uIjogeyJhbGdvcml0aG0iOiAiYWVzLXNpdiIsICJlbmNyeXB0aW9uX2RhdGEiOiAiYWVzLWdjbSJ9LCAiYWVhZF9iaW5kaW5nIjogdHJ1ZSwgImVuY3J5cHRlZF9hdCI6ICIyMDI2LTA5LTE4VDE0OjAxOjQ2WiJ9
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `fd013763abcb17337bf00f7409557bab` |
| `acc0` | `714043a5c41c6b990030949fed022281327fc1470a369c4882544d6aeb25987c770a30ee120282cd8f2dc3e4f7b21b291fefc158865393b0de77106d3f6446c9` |
| `acc.sha256` | `06322883f9110c46c4995be1c54f6763ef689c73befc458d9f282f6c272067fffb422107affe775e7bf9cbc0aed030f41f9a67652d7e50d30c91a05e1506dcc1` |
| `acc.scrypt` | `12bc8f20e9cf51fd8f5ed9f5d7c90afef78227da2b57a7b60a7c0aed18876de690b448b63410bbc30f86b6f07101e2cf3be9687f8b944c1c6a8cf2587ad98490` |
| `K` | `ea1fddf995c746a0148d88b7cd76dbe05acc1a2dd85dab2c37c00616a92e0f9c` |
| `key` | `ea1fddf995c746a0148d88b7cd76dbe05acc1a2dd85dab2c37c00616a92e0f9c` |
| `aad_len` | `496` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.56 v9 sequential, AES-SIV with a Balloon stage: 32-byte key (HF-7)
File: `openssl_encrypt/unittests/testfiles/format_spec/v9_seq_aessiv_balloon.enc`; password `spec-vector-password`; size 661 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 9,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "2xs8rpwL73ypVW4pR1BNyQ==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "balloon": {
    "enabled": true,
    "rounds": 1,
    "time_cost": 1,
    "space_cost": 16,
    "parallelism": 1,
    "hash_len": 64
   }
  }
 },
 "hashes": {},
 "encryption": {
  "algorithm": "aes-siv",
  "encryption_data": "aes-gcm"
 },
 "aead_binding": true
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDksICJtb2RlIjogInN5bW1ldHJpYyIsICJkZXJpdmF0aW9uX2NvbmZpZyI6IHsic2FsdCI6ICIyeHM4cnB3TDczeXBWVzRwUjFCTnlRPT0iLCAiaGFzaF9jb25maWciOiB7InNoYTI1NiI6IHsicm91bmRzIjogMn19LCAia2RmX2NvbmZpZyI6IHsiYmFsbG9vbiI6IHsiZW5hYmxlZCI6IHRydWUsICJyb3VuZHMiOiAxLCAidGltZV9jb3N0IjogMSwgInNwYWNlX2Nvc3QiOiAxNiwgInBhcmFsbGVsaXNtIjogMSwgImhhc2hfbGVuIjogNjR9fX0sICJoYXNoZXMiOiB7fSwgImVuY3J5cHRpb24iOiB7ImFsZ29yaXRobSI6ICJhZXMtc2l2IiwgImVuY3J5cHRpb25fZGF0YSI6ICJhZXMtZ2NtIn0sICJhZWFkX2JpbmRpbmciOiB0cnVlLCAiZW5jcnlwdGVkX2F0IjogIjIwMjYtMDktMThUMTQ6MDE6NDZaIn0=
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `db1b3cae9c0bef7ca9556e2947504dc9` |
| `acc0` | `dab09b1b7e262d0605d21947ceefab72505aa8473822d66b67a760d2cc03aa8a2739e627fdd19ec54e2bf99618200bb2f81bd6354f6e998a26573bcdecf40e22` |
| `acc.sha256` | `b617dda4c71343932275124c6b97e5d4f0903e76fdc945d4cda372c37d1d49c6b6625ada6a931550446d32d39c753c3ed69c0e68a66be63d110e473e58ffbef8` |
| `acc.balloon` | `a00f192fbb8cb7a4eaaeacfe646d2a27d02d83f4f5c89869e894f71f6c58ac6f0f3f57d59a5818b788e9a16b94ac09e727c099d8bb5f5ae2d0d039f2c75bd382` |
| `K` | `ca6d1430c41835e0dcab3e7cd2f0a461fc0e636d033665afe7c851a5bcd18100` |
| `key` | `ca6d1430c41835e0dcab3e7cd2f0a461fc0e636d033665afe7c851a5bcd18100` |
| `aad_len` | `556` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.57 v9 sequential, Threefish-512 with a scrypt stage: 32-byte chain output HKDF-expanded to 64 (HF-7)
File: `openssl_encrypt/unittests/testfiles/format_spec/v9_seq_threefish512_scrypt.enc`; password `spec-vector-password`; size 629 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 9,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "2xO/XdhTNSgyNSv/HPS0ww==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 64,
    "r": 1,
    "p": 1,
    "rounds": 1
   }
  }
 },
 "hashes": {},
 "encryption": {
  "algorithm": "threefish-512",
  "encryption_data": "aes-gcm"
 },
 "aead_binding": true
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDksICJtb2RlIjogInN5bW1ldHJpYyIsICJkZXJpdmF0aW9uX2NvbmZpZyI6IHsic2FsdCI6ICIyeE8vWGRoVE5TZ3lOU3YvSFBTMHd3PT0iLCAiaGFzaF9jb25maWciOiB7InNoYTI1NiI6IHsicm91bmRzIjogMn19LCAia2RmX2NvbmZpZyI6IHsic2NyeXB0IjogeyJlbmFibGVkIjogdHJ1ZSwgIm4iOiA2NCwgInIiOiAxLCAicCI6IDEsICJyb3VuZHMiOiAxfX19LCAiaGFzaGVzIjoge30sICJlbmNyeXB0aW9uIjogeyJhbGdvcml0aG0iOiAidGhyZWVmaXNoLTUxMiIsICJlbmNyeXB0aW9uX2RhdGEiOiAiYWVzLWdjbSJ9LCAiYWVhZF9iaW5kaW5nIjogdHJ1ZSwgImVuY3J5cHRlZF9hdCI6ICIyMDI2LTA5LTE4VDE0OjAxOjQ3WiJ9
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `db13bf5dd853352832352bff1cf4b4c3` |
| `acc0` | `f77ffa082f108a3d85e2699e17148370b2bdc2cca6a75b660b8897df3a0b1d65c3d51ea2cfb7df4d746a69dbb0a898f03773b7d2c88e801d25b3662c618fd523` |
| `acc.sha256` | `18a600917e84b8cf14d5ddd095d523fbfb5a1a1e422eedd516aa9e865d6cb8ef59e3af855860f08b0b581a4d6b712558267a0478c3fb284a83fe234f30874251` |
| `acc.scrypt` | `c192a583c724b102a6c2c4b21d78fcc8cfc4a56c8e7be9169adf393b4674defa1be3cab9d089119edfbbfbfee6b8dfd007faeb8e3824248679266bcea65e880a` |
| `K` | `53017d4b8fbc0067068cde346256ca76d69bc46af87977bad3cf7902d8efd675` |
| `key` | `065c752c742b16a0ae283ba2d69e0b3f30e13d2a858c6943db3934861085f338cf09783e482acb2a98d00b66b9ea21f40d60bf06e2273ca8a7aff3256bcca7fe` |
| `aad_len` | `504` |
| `threefish.nonce` | `ed2d4604ec9f1870de0812a8980a68a3f97f419f0dd8bf8b942172e635b0d416` |
| `threefish.ciphertext` | `0cea6d0d71381e2e065a7b74566839272ecb4b83351c3ac759da4ae0a861062d17df7f9834e5b2276440a9534b` |
| `threefish.tag` | `88087ed822cd1aa559ab6a5b03dd8bf8` |
| `threefish.poly_key` | `4ef9c168e3d48894162a68df21c19ec596a8fe30c484f4dc7af2abc0f9d8aca7` |
| `threefish.counter0` | `f97f419f0dd8bf8b942172e635b0d416000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000` |
| `threefish.keystream0` | `5882082d004d774d6d7a1906391f570748a433a35f6957b72afa2596cd1326597fba5ff4559fcb07002fce7d41befca4601e52c94f3819a177aa31ed15fa50f3` |
| `threefish.counter1` | `f97f419f0dd8bf8b942172e635b0d416010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000` |
| `threefish.keystream1` | `96934c9fc0be663bdb6199e5264e43afbefdfb1927575cb6ffc5772f64c944c470cc3945e0040bfb7abc65d447d8aaad940465f26c771a5761276f808dcb1651` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.58 v9 sequential, Threefish-1024 with a scrypt stage: 32-byte chain output HKDF-expanded to 128 (HF-7)
File: `openssl_encrypt/unittests/testfiles/format_spec/v9_seq_threefish1024_scrypt.enc`; password `spec-vector-password`; size 677 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 9,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "yvu1DFqUp7E257wTeoL9TA==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 64,
    "r": 1,
    "p": 1,
    "rounds": 1
   }
  }
 },
 "hashes": {},
 "encryption": {
  "algorithm": "threefish-1024",
  "encryption_data": "aes-gcm"
 },
 "aead_binding": true
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDksICJtb2RlIjogInN5bW1ldHJpYyIsICJkZXJpdmF0aW9uX2NvbmZpZyI6IHsic2FsdCI6ICJ5dnUxREZxVXA3RTI1N3dUZW9MOVRBPT0iLCAiaGFzaF9jb25maWciOiB7InNoYTI1NiI6IHsicm91bmRzIjogMn19LCAia2RmX2NvbmZpZyI6IHsic2NyeXB0IjogeyJlbmFibGVkIjogdHJ1ZSwgIm4iOiA2NCwgInIiOiAxLCAicCI6IDEsICJyb3VuZHMiOiAxfX19LCAiaGFzaGVzIjoge30sICJlbmNyeXB0aW9uIjogeyJhbGdvcml0aG0iOiAidGhyZWVmaXNoLTEwMjQiLCAiZW5jcnlwdGlvbl9kYXRhIjogImFlcy1nY20ifSwgImFlYWRfYmluZGluZyI6IHRydWUsICJlbmNyeXB0ZWRfYXQiOiAiMjAyNi0wOS0xOFQxNDowMTo0N1oifQ==
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `cafbb50c5a94a7b136e7bc137a82fd4c` |
| `acc0` | `660ebae6a9d027b9854c0afe5b24f2435ff3733ae41ffe5995bf2535992ec162416a7613e5fb3f5561aea2d08065bca763572cb87dc9fe7c946358028ba1f31d61a0fd222c2b89b51162ac9f68e6226fa332c783303a6117763f9adbfed584d3d7520041a9c9d8769a41e4751d66ddb02c02c6436c4412c6ae99f9059f348753` |
| `acc.sha256` | `56e03acf54da1f1009f5eaf44d3309e3f2717a8dd7b82e560d49ebdf5724dc17848feda61ff2ed1c852f505d69c002ca535af031ee32aeeb3030922cd779078c0bd2d1d89102dea73ca566a845ba51b2cd56357e8e5c39a62553ecc2cc0290abaf54a4b4342ba17352394709a24cb793f939b9d538ace4629420f374718ed3b9` |
| `acc.scrypt` | `d676928f29cfae43612f5ae70e2314990f176c7165c693222e05f877552c98eee0a9faa8a6a42b6fb784ca94712562b90c36958a88b277d2c17b5eae8a11958693c9b7f5ee30cfc0a4f54c47ae04b90c0a9d19d3ae2bb6155dd6b0aaada50a39108991503b4c7a4c3fb2409f8df766dbc40f4adad70ba144ec216744550ca15a` |
| `K` | `be19f7d3cd71a2ecbe5ec8258e26eb18d48e28a4fac8d6bf9bd9756ecaa35e44` |
| `key` | `d8595f054f079bd2ebf5881a996784f3de96c32b82717d3f0680b7e5f536174fbb660bb89d206b9af94c2291a156582e9066c73c1e45fa60d83ea42dc69cfe3424b6c476cfbce12c1abcf0628fe9845880dd785132af6af82d05fc002430ebad5a0796e2d7fa5336b9ed8a34dbe48e21c6cf01c32594353d1e044a59eecffc8e` |
| `aad_len` | `508` |
| `threefish.nonce` | `396a78bb76636bd82521898db743ac483666b435249f19b03f9088a86527a535987e6be8dd5799c833bd5a2ce3c389049d2c6a6001f58478dd0e3c59aa767cb7` |
| `threefish.ciphertext` | `e0e5cb509fa32e1b0c1450ff26bd985043fac6110fcd6c4c59ac394a0691865e6e31300d735cd0a5299ffe627e` |
| `threefish.tag` | `3004838e93da74e375c338db95ea2825` |
| `threefish.poly_key` | `f7395cb488aecf647a09e4ec439364929e301af9d97c46444892cc8e20729cd8` |
| `threefish.counter0` | `3666b435249f19b03f9088a86527a535987e6be8dd5799c833bd5a2ce3c389049d2c6a6001f58478dd0e3c59aa767cb70000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000` |
| `threefish.keystream0` | `b48dae70eed647786734328d49caf6702595be3165b8013c2a8c563c63e3a62a065410611226a9854df0994c7486425810114d541e6ea0c46886e4844c355d5bfb5156a49cb3f14379c25713579d3a181cdcf01e0d8effffa751cfebb619bd1de5cf15a1dde08ea348589344d97068f783688f1b2dfbd528b338b77f68a2e766` |
| `threefish.counter1` | `3666b435249f19b03f9088a86527a535987e6be8dd5799c833bd5a2ce3c389049d2c6a6001f58478dd0e3c59aa767cb70100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000` |
| `threefish.keystream1` | `adb09fd6fb93f7591266f661fed65c6576870d8c9093c2b2640865efa9be3628ee2eef0d7e548a067b8c775b02be40a55e66459500060e4b892d938f359122e38f492237cb9638bfc77773b55fef6f6fb2a783b401afd9aed6be149f1d19efd73695586500f4452a6e583199c815fd14661e520277d6e59125b8445528db1a15` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.59 v5, signature-key hybrid mayo-1-hybrid (Appendix A.9; historical, fv 5–6 only)
File: `openssl_encrypt/unittests/testfiles/format_spec/corpus/v5/test1_mayo-1-hybrid-xchacha20-poly1305.txt`; password `1234`; size 3542 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 5,
 "derivation_config": {
  "salt": "f+wggtSGGJBxEsfA14wCEA==",
  "hash_config": {
   "blake2b": {
    "rounds": 100
   },
   "shake256": {
    "rounds": 100
   }
  },
  "kdf_config": {
   "argon2": {
    "enabled": true,
    "time_cost": 3,
    "memory_cost": 65536,
    "parallelism": 4,
    "hash_len": 32,
    "type": 2,
    "rounds": 1
   }
  }
 },
 "hashes": {
  "original_hash": "d2a84f4b8b650937ec8f73cd8be2c74add5a911ba64df27458ed8229da804a26",
  "encrypted_hash": "57f91559a5a4ba547b30545f7d14788dacac65c6b2a85f02d2bb0ab8a56749e4"
 },
 "encryption": {
  "algorithm": "mayo-1-hybrid",
  "encryption_data": "xchacha20-poly1305",
  "pqc_public_key": "<b64, 1168 bytes>",
  "pqc_private_key": "+Q8HFzlRz3otGP4VYTsFf2Tnfex+jyo2ioaP/O6DNN8Sj7iQbR+NuBZiukaUYU6kkKB4Yg==",
  "pqc_key_salt": "8V6TrpFM/9+pNAYqzOFkaA==",
  "pqc_key_encrypted": true
 }
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDUsICJkZXJpdmF0aW9uX2NvbmZpZyI6IHsic2FsdCI6ICJmK3dnZ3RTR0dKQnhFc2ZBMTR3Q0VBPT0iLCAiaGFzaF9jb25maWciOiB7InNoYTUxMiI6IHsicm91bmRzIjogMH0sICJzaGEyNTYiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yNTYiOiB7InJvdW5kcyI6IDB9LCAic2hhM181MTIiOiB7InJvdW5kcyI6IDB9LCAiYmxha2UyYiI6IHsicm91bmRzIjogMTAwfSwgInNoYWtlMjU2IjogeyJyb3VuZHMiOiAxMDB9LCAid2hpcmxwb29sIjogeyJyb3VuZHMiOiAwfX0sICJrZGZfY29uZmlnIjogeyJzY3J5cHQiOiB7ImVuYWJsZWQiOiBmYWxzZSwgIm4iOiAxMjgsICJyIjogOCwgInAiOiAxLCAicm91bmRzIjogMH0sICJhcmdvbjIiOiB7ImVuYWJsZWQiOiB0cnVlLCAidGltZV9jb3N0IjogMywgIm1lbW9yeV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJoYXNoX2xlbiI6IDMyLCAidHlwZSI6IDIsICJyb3VuZHMiOiAxfSwgImJhbGxvb24iOiB7ImVuYWJsZWQiOiBmYWxzZSwgInRpbWVfY29zdCI6IDMsICJzcGFjZV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJyb3VuZHMiOiAwfX19LCAiaGFzaGVzIjogeyJvcmlnaW5hbF9oYXNoIjogImQyYTg0ZjRiOGI2NTA5MzdlYzhmNzNjZDhiZTJjNzRhZGQ1YTkxMWJhNjRkZjI3NDU4ZWQ4MjI5ZGE4MDRhMjYiLCAiZW5jcnlwdGVkX2hhc2giOiAiNTdmOTE1NTlhNWE0YmE1NDdiMzA1NDVmN2QxNDc4OGRhY2FjNjVjNmIyYTg1ZjAyZDJiYjBhYjhhNTY3NDllNCJ9LCAiZW5jcnlwdGlvbiI6IHsiYWxnb3JpdGhtIjogIm1heW8tMS1oeWJyaWQiLCAiZW5jcnlwdGlvbl9kYXRhIjogInhjaGFjaGEyMC1wb2x5MTMwNSIsICJwcWNfcHVibGljX2tleSI6ICJlTFNXYzJDVVlkbUFkc0FTMDh0OVZLdXZqYmgyTHdoQkJDclVxYzNTVHhjczB0TGR2aXk0RWhYRVNnMHVnR0xyQ3RCRUVaemRDMjA0ZnFiUEw4dHVSTlV4YXRQbXQ4bzVza25mOUl4YUk5NE82aGFVbnBJejYxSGZHTFg3dkVGaEFVM0VBb0Q1NHUvTDlvUUYvVWJITGorckVWQVYyN0x1ZkIrY3NCaVdwVzl0UkxxYlZkV3BNRzl2NXR5WkdJOVdrUGVOWGFza1VxNGRWTUtmWDlUNEhxaGFhNzkxZ202TXN3d3FqNG1LK3VPZ2V1MENtVFRjNVNSUUtJd0FsV0w1S2dJWk1CVHhWbU4wc3pDQlJBU3lEWXlMVjllNCtFRFJaTUdMaG0rc1R4OGp6MjNtbElRWklnUnpWSEpjZHRKVTRjSDFuVFRqbEQ4RjBGblk2Y0NDVyt0NmEzZG4xblc1dStPeXdRUUpjaGJ1czgwdStsamRqSXlROWRXVlNkVllPL0tOMlg2YUtGajNxSElCdjRXd1dGRHJGN3NhamtNK1FEdEpqM2ZVRkFOYkltcjdjY3J0ZWQrN0FqYTFKL2pIY0hTMEsxYzhPdmNQNjg3VFFkVVAxTVU0NFUwSkUzS1NlSDNaTm1uL0duWVhwTkhpS2RSaDJtVld3RUt5dFdrUXhnZjlwUFRvWEErRTBFMUJHRjFBbDBjWGEzbzZRVHBpOWViaWhET0pERjZlQ3R5Qmdqak5NMGtOQ0tZbzhNSE1SWHVmOHp1NWZyZHdCS0dYSklvbGZ4TTJwSnRvQkdYR2FidUJMZ3YzOG1HNVVyWGxIc2pDREZtcVM1WGJ2TlZaVEJQak44SUIrZ1M5U29aT3pibWdqV2ViUkpRVXJPOUFqa0Zka1VnRngyVS9ycm42UVlidlZ6bmZUbWxZdjhVNnc3YVI4QWJkWHB4V3htRm5PT1JJNG1xMHcxeHY4eEZWanU4dm1TYlMyN2dWS281MVMwZzdML1RPTDdTSC9zM0doYnMzazhJbGZtTmlpNjJRUGhUaU02T1pQWnFVdTRtTkNjZ3dWak1zMFZ1UStWdHNZQ1ZYMGN5NVI3VmZKcHVZUXloV3d5K1gzU3NMSEM0ZzJBaHg0dHZ2akhLK0M0S3pqNVlnYVozTkhBS1FvWlEvWlUxdXA5L2RPR3hhK1RyZkg4RmExUlpxMzJYTU5peTg0TUJacFFEeVRDbHdkTHdyVGJJZXZFM0cwcUxxd2hoZ2xEcTR2eW9DNzNUVmlBbXNiZm96dStCdWRmeURQdHQ3bDlwY1loZ1FPc2xPMGZhb2FXZ1RMWk1SOWNFUUZ3YmRybllwb093MEx6T1hrNlAwZUhXRkVtLzFHeXRFcGp6ZlFKOHZ1QTgrSXFTYlRpNFJ4L0VJUlpsS21JMW95aCtCQllvcnNOU0tFeFpsZklWaUZyMUlRczNJRWdnNkJyTFZOU0dNdGgrT0FsajA3dzR1ZlJBSUd4Rk5HYURrT01UaGt5aWE5ZVM3bWZhbit2bGZCZk9NUXFXM2REUHk5WCtUbzBtNnBiYlRtMzl5YXo1djNTM29rSEZ2dllvRHMyb25Qd2xScncvcmRiWk4wMDNxSDduQ2hhcnVKaUVpQlpMZmtyRTcyVjRmMjJaaytlOGNNQ1BzYXg3WG5VNkVrVHNCR1Q3alpxekhmazhjWlZlbWNpMHd3eHVSQkRoa25Ia0pwK3ZNbE1vZmcyUE9PQWk3QWx2S0xNNDMvMVYzZUNUUEZaVlRsYkgyUG5vVSt2NGo3Zm1adVc3TWVCZkZaTDBOc0J1R3BNS3U4aDd2WVlFaVVhbGJoVkpBRXhpYVUvVS9KSG04dDJPL2hFUW5GeUZzOFJiU1ZvTzFoTFIxdkJpWUlMQWVSYUVGbStGa1pkdlFpV3ErekY3Ui8xdTlDVHJxdk1GVWdGbnBGSk9BendsZmxmelYvekVvdDJQemhWQmFDa2FYZzRPcUEzVzZyem04Z01jWEJaQS9qNlMvMUJoelJMVE5BV1ZIZlNTY05yV0RQRHZORm4ycWtsY1FEaklrS3NpN1F3PT0iLCAicHFjX3ByaXZhdGVfa2V5IjogIitROEhGemxSejNvdEdQNFZZVHNGZjJUbmZleCtqeW8yaW9hUC9PNkROTjhTajdpUWJSK051QlppdWthVVlVNmtrS0I0WWc9PSIsICJwcWNfa2V5X3NhbHQiOiAiOFY2VHJwRk0vOStwTkFZcXpPRmthQT09IiwgInBxY19rZXlfZW5jcnlwdGVkIjogdHJ1ZX19
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `7fec2082d48618907112c7c0d78c0210` |
| `acc0` | `f35e2c570cc042b55924386d1c62648a4f49c9bd61dfb35f8072c2021d28377f` |
| `acc.blake2b` | `e3099379c677a92d233b7186773246dfe738954e434f5a5d624dd19948c6ebc5` |
| `acc.shake256` | `f26ca19770f9e78a21870746764e7179614dcb25aa5a4c9db63793b5203f39ba` |
| `acc.argon2` | `bd6e51ee629884cf56ba7fb2ce1752def973f04d31000747904d13030c793ca4` |
| `K` | `bd6e51ee629884cf56ba7fb2ce1752def973f04d31000747904d13030c793ca4` |
| `key` | `bd6e51ee629884cf56ba7fb2ce1752def973f04d31000747904d13030c793ca4` |
| `pqc.private_key_len` | `24` |
| `pqc.sig_data_key` | `e4770496061491616c68e6f492d4c068a87269fe8ac9f1040386b7601c8994e9` |

Plaintext (12 bytes): `b'Hello World\n'`; SHA-256 `d2a84f4b8b650937ec8f73cd8be2c74add5a911ba64df27458ed8229da804a26`.

### 13.60 v5, signature-key hybrid cross-128-hybrid (Appendix A.9; historical)
File: `openssl_encrypt/unittests/testfiles/format_spec/corpus/v5/test1_cross-128-hybrid-xchacha20-poly1305.txt`; password `1234`; size 1618 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 5,
 "derivation_config": {
  "salt": "ZWLe5bnhnb0U1oMglzjbkQ==",
  "hash_config": {
   "blake2b": {
    "rounds": 100
   },
   "shake256": {
    "rounds": 100
   }
  },
  "kdf_config": {
   "argon2": {
    "enabled": true,
    "time_cost": 3,
    "memory_cost": 65536,
    "parallelism": 4,
    "hash_len": 32,
    "type": 2,
    "rounds": 1
   }
  }
 },
 "hashes": {
  "original_hash": "d2a84f4b8b650937ec8f73cd8be2c74add5a911ba64df27458ed8229da804a26",
  "encrypted_hash": "eaf40282be801930905f0dd958a16c29d14d159e04a3e411308276dbd8f553cf"
 },
 "encryption": {
  "algorithm": "cross-128-hybrid",
  "encryption_data": "xchacha20-poly1305",
  "pqc_public_key": "JyAv2jVy3GWB51mU9sq2OApU+7KQRCW8PzLaQpQIv+oFLUxvTSFqH6aNM4eGubH0xsd0s3QqoUxQINTe1Jyc9Sxpj9oxsxo0XhkhvTA=",
  "pqc_private_key": "HL+N4atiZ1aTAvpZZ0UBEDTb0PEmkSRWEY8l/+oL8DkLXByytj0/iL4r2oyVlU0BovQqJUFLLGRQiafh",
  "pqc_key_salt": "EyrG2GKmIJ+Ysa+3B6fLZg==",
  "pqc_key_encrypted": true
 }
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDUsICJkZXJpdmF0aW9uX2NvbmZpZyI6IHsic2FsdCI6ICJaV0xlNWJuaG5iMFUxb01nbHpqYmtRPT0iLCAiaGFzaF9jb25maWciOiB7InNoYTUxMiI6IHsicm91bmRzIjogMH0sICJzaGEyNTYiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yNTYiOiB7InJvdW5kcyI6IDB9LCAic2hhM181MTIiOiB7InJvdW5kcyI6IDB9LCAiYmxha2UyYiI6IHsicm91bmRzIjogMTAwfSwgInNoYWtlMjU2IjogeyJyb3VuZHMiOiAxMDB9LCAid2hpcmxwb29sIjogeyJyb3VuZHMiOiAwfX0sICJrZGZfY29uZmlnIjogeyJzY3J5cHQiOiB7ImVuYWJsZWQiOiBmYWxzZSwgIm4iOiAxMjgsICJyIjogOCwgInAiOiAxLCAicm91bmRzIjogMH0sICJhcmdvbjIiOiB7ImVuYWJsZWQiOiB0cnVlLCAidGltZV9jb3N0IjogMywgIm1lbW9yeV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJoYXNoX2xlbiI6IDMyLCAidHlwZSI6IDIsICJyb3VuZHMiOiAxfSwgImJhbGxvb24iOiB7ImVuYWJsZWQiOiBmYWxzZSwgInRpbWVfY29zdCI6IDMsICJzcGFjZV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJyb3VuZHMiOiAwfX19LCAiaGFzaGVzIjogeyJvcmlnaW5hbF9oYXNoIjogImQyYTg0ZjRiOGI2NTA5MzdlYzhmNzNjZDhiZTJjNzRhZGQ1YTkxMWJhNjRkZjI3NDU4ZWQ4MjI5ZGE4MDRhMjYiLCAiZW5jcnlwdGVkX2hhc2giOiAiZWFmNDAyODJiZTgwMTkzMDkwNWYwZGQ5NThhMTZjMjlkMTRkMTU5ZTA0YTNlNDExMzA4Mjc2ZGJkOGY1NTNjZiJ9LCAiZW5jcnlwdGlvbiI6IHsiYWxnb3JpdGhtIjogImNyb3NzLTEyOC1oeWJyaWQiLCAiZW5jcnlwdGlvbl9kYXRhIjogInhjaGFjaGEyMC1wb2x5MTMwNSIsICJwcWNfcHVibGljX2tleSI6ICJKeUF2MmpWeTNHV0I1MW1VOXNxMk9BcFUrN0tRUkNXOFB6TGFRcFFJditvRkxVeHZUU0ZxSDZhTk00ZUd1YkgweHNkMHMzUXFvVXhRSU5UZTFKeWM5U3hwajlveHN4bzBYaGtodlRBPSIsICJwcWNfcHJpdmF0ZV9rZXkiOiAiSEwrTjRhdGlaMWFUQXZwWlowVUJFRFRiMFBFbWtTUldFWThsLytvTDhEa0xYQnl5dGowL2lMNHIyb3lWbFUwQm92UXFKVUZMTEdSUWlhZmgiLCAicHFjX2tleV9zYWx0IjogIkV5ckcyR0ttSUorWXNhKzNCNmZMWmc9PSIsICJwcWNfa2V5X2VuY3J5cHRlZCI6IHRydWV9fQ==
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `6562dee5b9e19dbd14d683209738db91` |
| `acc0` | `5a2279d0d5b48649f8a2177b79392ecc8d5e0b1428616755bd93013f3654884d` |
| `acc.blake2b` | `f9d16c12f8cfeb097586da4513fa0fb5a888fce68f50f625985346ab0c5d3587` |
| `acc.shake256` | `c8fad4228d45449de4d24a412230aaa638c6c25377d209821cabfe15755db697` |
| `acc.argon2` | `33710eed71e26563d6a5b53c4dc377c534917860df2779fe182611596d1fdcc4` |
| `K` | `33710eed71e26563d6a5b53c4dc377c534917860df2779fe182611596d1fdcc4` |
| `key` | `33710eed71e26563d6a5b53c4dc377c534917860df2779fe182611596d1fdcc4` |
| `pqc.private_key_len` | `32` |
| `pqc.sig_data_key` | `69c3b6cc161b35513f3fe83ce3eeab9740e1daf5bb84a824c9554032d416a049` |

Plaintext (12 bytes): `b'Hello World\n'`; SHA-256 `d2a84f4b8b650937ec8f73cd8be2c74add5a911ba64df27458ed8229da804a26`.

### 13.61 v3 (flat metadata), aes-gcm-siv with pbkdf2 10 000 (nested count) and sha3_512×100: loud variant only (A.1, A-2, HF-11)
File: `openssl_encrypt/unittests/testfiles/format_spec/corpus/v3/test1_aes-gcm-siv.txt`; password `1234`; size 1046 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 3,
 "salt": "3SGfLDCu3GSvktx9IX4IaA==",
 "hash_config": {
  "sha512": 0,
  "sha256": 0,
  "sha3_256": 0,
  "sha3_512": 100,
  "blake2b": 0,
  "shake256": 0,
  "whirlpool": 0,
  "scrypt": {
   "enabled": false,
   "n": 128,
   "r": 8,
   "p": 1,
   "rounds": 1
  },
  "argon2": {
   "enabled": false,
   "time_cost": 3,
   "memory_cost": 65536,
   "parallelism": 4,
   "hash_len": 32,
   "type": 2,
   "rounds": 1
  },
  "balloon": {
   "enabled": false,
   "time_cost": 3,
   "space_cost": 65536,
   "parallelism": 4,
   "rounds": 2
  },
  "pbkdf2_iterations": 10000,
  "type": "id"
 },
 "pbkdf2_iterations": 100000,
 "original_hash": "d2a84f4b8b650937ec8f73cd8be2c74add5a911ba64df27458ed8229da804a26",
 "encrypted_hash": "fb30d4b115bb1d1772992cde21b8e2a9e52988d187057360199b2e90aa8ae9bc",
 "algorithm": "aes-gcm-siv"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDMsICJzYWx0IjogIjNTR2ZMREN1M0dTdmt0eDlJWDRJYUE9PSIsICJoYXNoX2NvbmZpZyI6IHsic2hhNTEyIjogMCwgInNoYTI1NiI6IDAsICJzaGEzXzI1NiI6IDAsICJzaGEzXzUxMiI6IDEwMCwgImJsYWtlMmIiOiAwLCAic2hha2UyNTYiOiAwLCAid2hpcmxwb29sIjogMCwgInNjcnlwdCI6IHsiZW5hYmxlZCI6IGZhbHNlLCAibiI6IDEyOCwgInIiOiA4LCAicCI6IDEsICJyb3VuZHMiOiAxfSwgImFyZ29uMiI6IHsiZW5hYmxlZCI6IGZhbHNlLCAidGltZV9jb3N0IjogMywgIm1lbW9yeV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJoYXNoX2xlbiI6IDMyLCAidHlwZSI6IDIsICJyb3VuZHMiOiAxfSwgImJhbGxvb24iOiB7ImVuYWJsZWQiOiBmYWxzZSwgInRpbWVfY29zdCI6IDMsICJzcGFjZV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJyb3VuZHMiOiAyfSwgInBia2RmMl9pdGVyYXRpb25zIjogMTAwMDAsICJ0eXBlIjogImlkIn0sICJwYmtkZjJfaXRlcmF0aW9ucyI6IDEwMDAwMCwgIm9yaWdpbmFsX2hhc2giOiAiZDJhODRmNGI4YjY1MDkzN2VjOGY3M2NkOGJlMmM3NGFkZDVhOTExYmE2NGRmMjc0NThlZDgyMjlkYTgwNGEyNiIsICJlbmNyeXB0ZWRfaGFzaCI6ICJmYjMwZDRiMTE1YmIxZDE3NzI5OTJjZGUyMWI4ZTJhOWU1Mjk4OGQxODcwNTczNjAxOTliMmU5MGFhOGFlOWJjIiwgImFsZ29yaXRobSI6ICJhZXMtZ2NtLXNpdiJ9
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `acc0` | `c31572ec1421f3a0cc34d09677be1ea187dc65c22fa52440093320507d1dd6b5` |
| `acc.sha3_512` | `f7fd5713c2fb8996b139c6f00a21915bd772ae9287c6b9679e17c0676599be4c` |
| `acc.pbkdf2` | `0a9a4ca3520dec6a7606597a0455c1291ecd870c04d6f1cc81a2411a40dff377` |
| `K` | `0a9a4ca3520dec6a7606597a0455c1291ecd870c04d6f1cc81a2411a40dff377` |
| `pbkdf2_variant_tried` | `loud` |
| `key` | `0a9a4ca3520dec6a7606597a0455c1291ecd870c04d6f1cc81a2411a40dff377` |
| `aad_len` | `None` |

Plaintext (12 bytes): `b'Hello World\n'`; SHA-256 `d2a84f4b8b650937ec8f73cd8be2c74add5a911ba64df27458ed8229da804a26`.

### 13.62 v3 (flat metadata), aes-gcm with argon2×1 (A.1)
File: `openssl_encrypt/unittests/testfiles/format_spec/corpus/v3/test1_aes-gcm.txt`; password `1234`; size 1026 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 3,
 "salt": "D5RSmZNLVTaYLm47lcH5ug==",
 "hash_config": {
  "sha512": 0,
  "sha256": 0,
  "sha3_256": 0,
  "sha3_512": 0,
  "blake2b": 0,
  "shake256": 0,
  "whirlpool": 0,
  "scrypt": {
   "enabled": false,
   "n": 128,
   "r": 8,
   "p": 1,
   "rounds": 1
  },
  "argon2": {
   "enabled": true,
   "time_cost": 3,
   "memory_cost": 65536,
   "parallelism": 4,
   "hash_len": 32,
   "type": 2,
   "rounds": 1
  },
  "balloon": {
   "enabled": false,
   "time_cost": 3,
   "space_cost": 65536,
   "parallelism": 4,
   "rounds": 2
  },
  "pbkdf2_iterations": 0,
  "type": "id"
 },
 "pbkdf2_iterations": 0,
 "original_hash": "d2a84f4b8b650937ec8f73cd8be2c74add5a911ba64df27458ed8229da804a26",
 "encrypted_hash": "ad4107a3dae801f5c874d917c15c54e351662f77e3b6f45fae922c94f6c08c42",
 "algorithm": "aes-gcm"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDMsICJzYWx0IjogIkQ1UlNtWk5MVlRhWUxtNDdsY0g1dWc9PSIsICJoYXNoX2NvbmZpZyI6IHsic2hhNTEyIjogMCwgInNoYTI1NiI6IDAsICJzaGEzXzI1NiI6IDAsICJzaGEzXzUxMiI6IDAsICJibGFrZTJiIjogMCwgInNoYWtlMjU2IjogMCwgIndoaXJscG9vbCI6IDAsICJzY3J5cHQiOiB7ImVuYWJsZWQiOiBmYWxzZSwgIm4iOiAxMjgsICJyIjogOCwgInAiOiAxLCAicm91bmRzIjogMX0sICJhcmdvbjIiOiB7ImVuYWJsZWQiOiB0cnVlLCAidGltZV9jb3N0IjogMywgIm1lbW9yeV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJoYXNoX2xlbiI6IDMyLCAidHlwZSI6IDIsICJyb3VuZHMiOiAxfSwgImJhbGxvb24iOiB7ImVuYWJsZWQiOiBmYWxzZSwgInRpbWVfY29zdCI6IDMsICJzcGFjZV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJyb3VuZHMiOiAyfSwgInBia2RmMl9pdGVyYXRpb25zIjogMCwgInR5cGUiOiAiaWQifSwgInBia2RmMl9pdGVyYXRpb25zIjogMCwgIm9yaWdpbmFsX2hhc2giOiAiZDJhODRmNGI4YjY1MDkzN2VjOGY3M2NkOGJlMmM3NGFkZDVhOTExYmE2NGRmMjc0NThlZDgyMjlkYTgwNGEyNiIsICJlbmNyeXB0ZWRfaGFzaCI6ICJhZDQxMDdhM2RhZTgwMWY1Yzg3NGQ5MTdjMTVjNTRlMzUxNjYyZjc3ZTNiNmY0NWZhZTkyMmM5NGY2YzA4YzQyIiwgImFsZ29yaXRobSI6ICJhZXMtZ2NtIn0=
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `0f945299934b5536982e6e3b95c1f9ba` |
| `acc0` | `b69d85b6771467ecbf8a5f5d807472dc3ecfae3f3d1c5f776c11109e622ab2fb` |
| `acc.argon2` | `af1b6533d603776c92f5e6a4b7f6e644387168ddeac5881f98a5a3b8626d8fba` |
| `K` | `af1b6533d603776c92f5e6a4b7f6e644387168ddeac5881f98a5a3b8626d8fba` |
| `key` | `af1b6533d603776c92f5e6a4b7f6e644387168ddeac5881f98a5a3b8626d8fba` |
| `aad_len` | `None` |

Plaintext (12 bytes): `b'Hello World\n'`; SHA-256 `d2a84f4b8b650937ec8f73cd8be2c74add5a911ba64df27458ed8229da804a26`.

### 13.63 v5, XChaCha 1-S with pre-v7 round salts (A.3), RandomX-free
File: `openssl_encrypt/unittests/testfiles/format_spec/corpus/v5/test1_fp100_xchacha_sha256_sha3512_scrypt.txt`; password `1234`; size 1218 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 5,
 "derivation_config": {
  "salt": "NP+ldyfwfxsK4UJTvRYn/g==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   },
   "sha3_512": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 128,
    "r": 8,
    "p": 1,
    "rounds": 10
   }
  }
 },
 "hashes": {
  "original_hash": "d2a84f4b8b650937ec8f73cd8be2c74add5a911ba64df27458ed8229da804a26",
  "encrypted_hash": "264279488c02cf0d9a7b5befee3287204885c0a8b270015b3f325895a24ad06c"
 },
 "encryption": {
  "algorithm": "xchacha20-poly1305",
  "encryption_data": "aes-gcm"
 }
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDUsICJkZXJpdmF0aW9uX2NvbmZpZyI6IHsic2FsdCI6ICJOUCtsZHlmd2Z4c0s0VUpUdlJZbi9nPT0iLCAiaGFzaF9jb25maWciOiB7InNoYTUxMiI6IHsicm91bmRzIjogMH0sICJzaGEyNTYiOiB7InJvdW5kcyI6IDJ9LCAic2hhM18yNTYiOiB7InJvdW5kcyI6IDB9LCAic2hhM181MTIiOiB7InJvdW5kcyI6IDJ9LCAiYmxha2UyYiI6IHsicm91bmRzIjogMH0sICJzaGFrZTI1NiI6IHsicm91bmRzIjogMH0sICJ3aGlybHBvb2wiOiB7InJvdW5kcyI6IDB9fSwgImtkZl9jb25maWciOiB7InNjcnlwdCI6IHsiZW5hYmxlZCI6IHRydWUsICJuIjogMTI4LCAiciI6IDgsICJwIjogMSwgInJvdW5kcyI6IDEwfSwgImFyZ29uMiI6IHsiZW5hYmxlZCI6IGZhbHNlLCAidGltZV9jb3N0IjogMywgIm1lbW9yeV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJoYXNoX2xlbiI6IDMyLCAidHlwZSI6IDIsICJyb3VuZHMiOiAwfSwgImJhbGxvb24iOiB7ImVuYWJsZWQiOiBmYWxzZSwgInRpbWVfY29zdCI6IDMsICJzcGFjZV9jb3N0IjogNjU1MzYsICJwYXJhbGxlbGlzbSI6IDQsICJyb3VuZHMiOiAwfX19LCAiaGFzaGVzIjogeyJvcmlnaW5hbF9oYXNoIjogImQyYTg0ZjRiOGI2NTA5MzdlYzhmNzNjZDhiZTJjNzRhZGQ1YTkxMWJhNjRkZjI3NDU4ZWQ4MjI5ZGE4MDRhMjYiLCAiZW5jcnlwdGVkX2hhc2giOiAiMjY0Mjc5NDg4YzAyY2YwZDlhN2I1YmVmZWUzMjg3MjA0ODg1YzBhOGIyNzAwMTViM2YzMjU4OTVhMjRhZDA2YyJ9LCAiZW5jcnlwdGlvbiI6IHsiYWxnb3JpdGhtIjogInhjaGFjaGEyMC1wb2x5MTMwNSIsICJlbmNyeXB0aW9uX2RhdGEiOiAiYWVzLWdjbSJ9fQ==
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `34ffa57727f07f1b0ae14253bd1627fe` |
| `acc0` | `3b361f9f9c65b894d48fd1817905ee12428b9228bd912ee59b3168050cbe5d07` |
| `acc.sha256` | `b59747540e28a1b2a7450fd6a52fbbb70f0165071897f09bb426696f28bef224` |
| `acc.sha3_512` | `1aaab67dc5fabeb63f7cc2b7a6315e5a134270dc211188ef53e25fde0d008e87` |
| `acc.scrypt` | `f134b9993888588ace7f0b9cf41986f14e568225938f86541b2f80c71a947e3a` |
| `K` | `f134b9993888588ace7f0b9cf41986f14e568225938f86541b2f80c71a947e3a` |
| `key` | `f134b9993888588ace7f0b9cf41986f14e568225938f86541b2f80c71a947e3a` |
| `aad_len` | `None` |
| `xchacha1.rule` | `one-shot: nonce = stored[0:12] of 24, ciphertext = blob[24:]` |

Plaintext (12 bytes): `b'Hello World\n'`; SHA-256 `d2a84f4b8b650937ec8f73cd8be2c74add5a911ba64df27458ed8229da804a26`.

### 13.64 v7, dropped scrypt stage (n = 0) with argon2, hkdf and randomx (HF-14)
File: `openssl_encrypt/unittests/testfiles/format_spec/corpus/v7/test1_fp136_chacha_sha256_sha3512_kdf1_scrypt.txt`; password `1234`; size 1574 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 7,
 "derivation_config": {
  "salt": "8acuavuCwYIAxsBIJWiH9w==",
  "hash_config": {
   "sha256": {
    "rounds": 2
   },
   "sha3_512": {
    "rounds": 2
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 0,
    "r": 8,
    "p": 1,
    "rounds": 1
   },
   "argon2": {
    "enabled": true,
    "time_cost": 3,
    "memory_cost": 65536,
    "parallelism": 1,
    "hash_len": 32,
    "type": 2,
    "rounds": 1
   },
   "hkdf": {
    "enabled": false,
    "rounds": 1,
    "algorithm": "sha256",
    "info": "openssl_encrypt_hkdf"
   },
   "randomx": {
    "enabled": true,
    "rounds": 1,
    "mode": "light",
    "height": 1,
    "hash_len": 32
   }
  }
 },
 "hashes": {
  "original_hash": "d2a84f4b8b650937ec8f73cd8be2c74add5a911ba64df27458ed8229da804a26"
 },
 "encryption": {
  "algorithm": "chacha20-poly1305",
  "encryption_data": "chacha20-poly1305"
 },
 "aead_binding": true
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDcsICJkZXJpdmF0aW9uX2NvbmZpZyI6IHsic2FsdCI6ICI4YWN1YXZ1Q3dZSUF4c0JJSldpSDl3PT0iLCAiaGFzaF9jb25maWciOiB7InNoYTUxMiI6IHsicm91bmRzIjogMH0sICJzaGEzODQiOiB7InJvdW5kcyI6IDB9LCAic2hhMjU2IjogeyJyb3VuZHMiOiAyfSwgInNoYTIyNCI6IHsicm91bmRzIjogMH0sICJzaGEzXzUxMiI6IHsicm91bmRzIjogMn0sICJzaGEzXzM4NCI6IHsicm91bmRzIjogMH0sICJzaGEzXzI1NiI6IHsicm91bmRzIjogMH0sICJzaGEzXzIyNCI6IHsicm91bmRzIjogMH0sICJibGFrZTJiIjogeyJyb3VuZHMiOiAwfSwgImJsYWtlMyI6IHsicm91bmRzIjogMH0sICJzaGFrZTI1NiI6IHsicm91bmRzIjogMH0sICJzaGFrZTEyOCI6IHsicm91bmRzIjogMH0sICJ3aGlybHBvb2wiOiB7InJvdW5kcyI6IDB9fSwgImtkZl9jb25maWciOiB7InNjcnlwdCI6IHsiZW5hYmxlZCI6IHRydWUsICJuIjogMCwgInIiOiA4LCAicCI6IDEsICJyb3VuZHMiOiAxfSwgImFyZ29uMiI6IHsiZW5hYmxlZCI6IHRydWUsICJ0aW1lX2Nvc3QiOiAzLCAibWVtb3J5X2Nvc3QiOiA2NTUzNiwgInBhcmFsbGVsaXNtIjogMSwgImhhc2hfbGVuIjogMzIsICJ0eXBlIjogMiwgInJvdW5kcyI6IDF9LCAiYmFsbG9vbiI6IHsiZW5hYmxlZCI6IGZhbHNlLCAidGltZV9jb3N0IjogMSwgInNwYWNlX2Nvc3QiOiAxMDI0LCAicGFyYWxsZWxpc20iOiAxLCAicm91bmRzIjogMH0sICJoa2RmIjogeyJlbmFibGVkIjogZmFsc2UsICJyb3VuZHMiOiAxLCAiYWxnb3JpdGhtIjogInNoYTI1NiIsICJpbmZvIjogIm9wZW5zc2xfZW5jcnlwdF9oa2RmIn0sICJyYW5kb214IjogeyJlbmFibGVkIjogdHJ1ZSwgInJvdW5kcyI6IDEsICJtb2RlIjogImxpZ2h0IiwgImhlaWdodCI6IDEsICJoYXNoX2xlbiI6IDMyfX19LCAiaGFzaGVzIjogeyJvcmlnaW5hbF9oYXNoIjogImQyYTg0ZjRiOGI2NTA5MzdlYzhmNzNjZDhiZTJjNzRhZGQ1YTkxMWJhNjRkZjI3NDU4ZWQ4MjI5ZGE4MDRhMjYifSwgImVuY3J5cHRpb24iOiB7ImFsZ29yaXRobSI6ICJjaGFjaGEyMC1wb2x5MTMwNSIsICJlbmNyeXB0aW9uX2RhdGEiOiAiY2hhY2hhMjAtcG9seTEzMDUifSwgImFlYWRfYmluZGluZyI6IHRydWV9
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `f1a72e6afb82c18200c6c048256887f7` |
| `acc0` | `2adaee8dd958518c9de5225d71c69efb5bf1fe9de9e8e9fa39ecce37b7385eed` |
| `acc.sha256` | `6d0472697b229c4606455ecd37e13532ae52c8e42ee10f328a565cfe244114d0` |
| `acc.sha3_512` | `19af246c83e5245ecfef9118be2293374bb44bf43f25275704a16293a0a38695` |
| `acc.argon2` | `35a26152b71b9c662fa16b47f45548fb196b485f0cc88d57ebcdbe9ff4d06da4` |
| `kdf.dropped` | `scrypt (invalid parameters n=0 r=8 p=1)` |
| `acc.randomx` | `7af4151d389d5b04fa5eee1bd8e08b6a0478d76f4ffaa846cf8ecd6f089a6307` |
| `K` | `7af4151d389d5b04fa5eee1bd8e08b6a0478d76f4ffaa846cf8ecd6f089a6307` |
| `key` | `7af4151d389d5b04fa5eee1bd8e08b6a0478d76f4ffaa846cf8ecd6f089a6307` |
| `aad_len` | `1516` |

Plaintext (12 bytes): `b'Hello World\n'`; SHA-256 `d2a84f4b8b650937ec8f73cd8be2c74add5a911ba64df27458ed8229da804a26`.

### 13.65 v5, AES-OCB3 [1.4.x only] with pbkdf2 (10 000) and argon2×10: both flag variants give the same key because argon2 already stretches (HF-11)
File: `openssl_encrypt/unittests/testfiles/format_spec/corpus/v5/test1_aes-ocb3.txt`; password `1234`; size 1226 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 5,
 "derivation_config": {
  "salt": "e0cTnQVXvjeJYRsdpkfl/A==",
  "hash_config": {},
  "kdf_config": {
   "pbkdf2": {
    "rounds": 10000
   },
   "scrypt": {
    "enabled": false,
    "n": 128,
    "r": 8,
    "p": 1,
    "rounds": 1
   },
   "argon2": {
    "enabled": true,
    "time_cost": 3,
    "memory_cost": 65536,
    "parallelism": 4,
    "hash_len": 32,
    "type": 2,
    "rounds": 10
   },
   "balloon": {
    "enabled": false,
    "time_cost": 3,
    "space_cost": 65536,
    "parallelism": 4,
    "rounds": 2
   }
  }
 },
 "hashes": {
  "original_hash": "d2a84f4b8b650937ec8f73cd8be2c74add5a911ba64df27458ed8229da804a26",
  "encrypted_hash": "51b7be9049ecac3cbf5af8c9bc3d106485627ddc12094fdbae6f6df04e6cb306"
 },
 "encryption": {
  "algorithm": "aes-ocb3",
  "encryption_data": "aes-gcm"
 }
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDUsICJkZXJpdmF0aW9uX2NvbmZpZyI6IHsic2FsdCI6ICJlMGNUblFWWHZqZUpZUnNkcGtmbC9BPT0iLCAiaGFzaF9jb25maWciOiB7InNoYTUxMiI6IHsicm91bmRzIjogMH0sICJzaGEyNTYiOiB7InJvdW5kcyI6IDB9LCAic2hhM18yNTYiOiB7InJvdW5kcyI6IDB9LCAic2hhM181MTIiOiB7InJvdW5kcyI6IDB9LCAiYmxha2UyYiI6IHsicm91bmRzIjogMH0sICJzaGFrZTI1NiI6IHsicm91bmRzIjogMH0sICJ3aGlybHBvb2wiOiB7InJvdW5kcyI6IDB9fSwgImtkZl9jb25maWciOiB7InBia2RmMiI6IHsicm91bmRzIjogMTAwMDB9LCAic2NyeXB0IjogeyJlbmFibGVkIjogZmFsc2UsICJuIjogMTI4LCAiciI6IDgsICJwIjogMSwgInJvdW5kcyI6IDF9LCAiYXJnb24yIjogeyJlbmFibGVkIjogdHJ1ZSwgInRpbWVfY29zdCI6IDMsICJtZW1vcnlfY29zdCI6IDY1NTM2LCAicGFyYWxsZWxpc20iOiA0LCAiaGFzaF9sZW4iOiAzMiwgInR5cGUiOiAyLCAicm91bmRzIjogMTB9LCAiYmFsbG9vbiI6IHsiZW5hYmxlZCI6IGZhbHNlLCAidGltZV9jb3N0IjogMywgInNwYWNlX2Nvc3QiOiA2NTUzNiwgInBhcmFsbGVsaXNtIjogNCwgInJvdW5kcyI6IDJ9fX0sICJoYXNoZXMiOiB7Im9yaWdpbmFsX2hhc2giOiAiZDJhODRmNGI4YjY1MDkzN2VjOGY3M2NkOGJlMmM3NGFkZDVhOTExYmE2NGRmMjc0NThlZDgyMjlkYTgwNGEyNiIsICJlbmNyeXB0ZWRfaGFzaCI6ICI1MWI3YmU5MDQ5ZWNhYzNjYmY1YWY4YzliYzNkMTA2NDg1NjI3ZGRjMTIwOTRmZGJhZTZmNmRmMDRlNmNiMzA2In0sICJlbmNyeXB0aW9uIjogeyJhbGdvcml0aG0iOiAiYWVzLW9jYjMiLCAiZW5jcnlwdGlvbl9kYXRhIjogImFlcy1nY20ifX0=
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `acc0` | `98d29ac3184dcad6c1cf682200558d4e60d33f93c803e64597ff8f21903aa3a5` |
| `acc.argon2` | `45a784523c410f4fef6a3cde50b1493a15eb781a1ffb6ecd9083469497bd7641` |
| `acc.pbkdf2` | `988341cd4e3fc57261c04d55d93e2838bf39d0e00943b7c974561245d7656176` |
| `K` | `988341cd4e3fc57261c04d55d93e2838bf39d0e00943b7c974561245d7656176` |
| `pbkdf2_variant_tried` | `quiet` |
| `key` | `988341cd4e3fc57261c04d55d93e2838bf39d0e00943b7c974561245d7656176` |
| `aad_len` | `None` |

Plaintext (12 bytes): `b'Hello World\n'`; SHA-256 `d2a84f4b8b650937ec8f73cd8be2c74add5a911ba64df27458ed8229da804a26`.

---

### 13.66 v13 sequential, hkdf stage with 3 rounds after a 2-round scrypt stage (round salts of §5.5)
File: `openssl_encrypt/unittests/testfiles/format_spec/v13_seq_hkdf_rounds3.enc`; password `spec-vector-password`; size 765 bytes.
Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains them and they are part of the AAD bytes):

```json
{
 "format_version": 13,
 "mode": "symmetric",
 "derivation_config": {
  "salt": "9qlndCBcEpkD8DY/iSduXw==",
  "hash_config": {
   "sha256": {
    "rounds": 3
   }
  },
  "kdf_config": {
   "scrypt": {
    "enabled": true,
    "n": 1024,
    "r": 8,
    "p": 1,
    "rounds": 2
   },
   "hkdf": {
    "enabled": true,
    "rounds": 3,
    "algorithm": "sha256",
    "info": "openssl_encrypt_hkdf"
   }
  }
 },
 "hashes": {},
 "encryption": {
  "algorithm": "aes-gcm",
  "encryption_data": "aes-gcm"
 },
 "aead_binding": true,
 "xor_mode": "sequential"
}
```
Literal header (`metadata_b64`, the §6.1 AAD bytes):

```
eyJmb3JtYXRfdmVyc2lvbiI6IDEzLCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7InNhbHQiOiAiOXFsbmRDQmNFcGtEOERZL2lTZHVYdz09IiwgImhhc2hfY29uZmlnIjogeyJzaGEyNTYiOiB7InJvdW5kcyI6IDN9fSwgImtkZl9jb25maWciOiB7InNjcnlwdCI6IHsiZW5hYmxlZCI6IHRydWUsICJuIjogMTAyNCwgInIiOiA4LCAicCI6IDEsICJyb3VuZHMiOiAyfSwgImhrZGYiOiB7ImVuYWJsZWQiOiB0cnVlLCAicm91bmRzIjogMywgImFsZ29yaXRobSI6ICJzaGEyNTYiLCAiaW5mbyI6ICJvcGVuc3NsX2VuY3J5cHRfaGtkZiJ9fX0sICJoYXNoZXMiOiB7fSwgImVuY3J5cHRpb24iOiB7ImFsZ29yaXRobSI6ICJhZXMtZ2NtIiwgImVuY3J5cHRpb25fZGF0YSI6ICJhZXMtZ2NtIn0sICJhZWFkX2JpbmRpbmciOiB0cnVlLCAieG9yX21vZGUiOiAic2VxdWVudGlhbCIsICJlbmNyeXB0ZWRfYXQiOiAiMjAyNi0xMi0xOFQxMzo1NDo0MVoifQ==
```
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `f6a96774205c129903f0363f89276e5f` |
| `acc0` | `e59e7293ec5aa7addbdedc19577a600b04a9b814457b7ccbbd26788f365f00b0` |
| `acc.sha256` | `3c08cae98efb08b892f5c4114b1ce3d6c8941fff52d33705f4f8ffad77ac1db8` |
| `acc.scrypt` | `c86ec3381c39ed0b0f3630ac034cbfce069889a9358691d1b577eba36241fcbf` |
| `acc.hkdf` | `af508654829e6ebef877e7e6ed0187153e7f68d83f11c84d60b17c4108d5d0d0` |
| `K` | `bea8fd16fc062ca0be6acf42f22bbb06f4da469a1d3f12529c1810c02b673167` |
| `key` | `bea8fd16fc062ca0be6acf42f22bbb06f4da469a1d3f12529c1810c02b673167` |
| `aad_len` | `664` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

The `hkdf` stage runs three rounds: `p = HKDF-SHA256(ikm = p, salt = s_i, info = b'openssl_encrypt_hkdf', len = 32)` with `s_0 = salt` and `s_1`, `s_2` the first 16 bytes of the value entering that round; the `scrypt` stage before it runs two rounds the same way (§5.5). Written by the 1.5.x reference after gitlab#390 (the stage could not be written with more than one round before); read by both lines.

## 14. Writing / encryption

Sections 1–13 describe the language of files a reader MUST accept. This
section describes the **subset a conforming writer is allowed to create**.
The two are deliberately different: the reader tolerates every form that
ever existed on disk, the writer emits one canonical modern form. Reader
tolerance (for example the lenient `payload_decode()` of §3.3, the legacy
nonce lengths of §7.1, the three XChaCha nonce-format-1 constructions of
§7.1.1, the sequential derivation of §5.3) is NOT writer syntax.

Every rule below was verified against the production writers of both
maintenance lines (1.4.x and 1.5.x) or is marked **[canonical choice]**: a
forward-looking rule the specification fixes where the two lines differ or
where production behaviour is a defect. The evidence for each rule (file,
symbol, probe, fixture) is recorded per finding `W-*` in
`WRITER_SPEC_RESOLUTION.md` (repository root); production defects found on
the way are listed in §14.15 and tracked in the issue tracker.

Three vocabularies are used throughout:

- **reader validity** — what §1–§13 say a reader MUST accept;
- **current writer conformance** — what a new writer MUST / SHOULD emit today
  (this section);
- **historical / compatibility writer behaviour** — forms that exist on disk
  because an older writer (or one of the two lines) produced them and that a
  modern writer MUST NOT normally create (§14.1 "compatibility writer").

Where a forward operation is the exact inverse of a reader rule, this section
says so and does not restate it ("derive the key exactly as §5.2 specifies");
where writer behaviour is not implied by the reader rule (what to choose,
what to draw, what to serialise, what to refuse) it is specified in full.

### 14.1 Writer profiles and version selection

**Current canonical writer.** A new implementation writing ordinary new
files MUST emit:

| Property | Value |
|---|---|
| `format_version` | **14** for every symmetric file (single cipher, cascade, streaming, envelope, PQC hybrid, hidden); **7** for recipient mode (§9.2, §14.11) |
| `mode` | `"symmetric"` (`"asymmetric"` only for §14.11) |
| derivation | the independent-XOR derivation of §5.2 with the v14 TLV seed; `xor_mode: "independent"` stamped on every symmetric file |
| metadata shape | §14.2 (insertion order, Python-default JSON separators, canonical sparse `hash_config` / `kdf_config`) |
| ciphers | the AEAD set of §14.5 plus Fernet; Camellia and AES-OCB3 MUST NOT be written |
| XChaCha | nonce format 2 only (`xchacha_nonce_format: 2`, 24 stored bytes, HChaCha20) |
| binding | `aead_binding: true` on every AEAD/cascade file; `hashes: {}`; `encrypted_hash` only on Fernet files; `original_hash` never |
| container | standard container of §3.3 with canonical padded Base64 and no trailing byte, or the hidden container of §3.4; armor per §14.13 |

The reference writers of both lines produce exactly this profile for
ordinary files (`encrypt_file` with no `format_version` / `xor_mode`
override), with the line differences listed in §14.2 and §14.15.

**Compatibility writer (optional).** Production exposes an explicit
`format_version` override (library parameter, CLI flag) and a sequential
derivation switch (`xor_mode: "sequential"`, CLI `--use-xor-composition`).
A compatibility writer MAY reproduce these historical forms only when
explicitly asked to; it MUST NOT be selected implicitly. What the
production override accepts (both lines identical, `encrypt_file` version
gate):

| Requested `format_version` | Production behaviour | Compatibility writer |
|:--:|---|---|
| none | 14, or **13** when `xor_mode == "sequential"` | canonical |
| 14 with `xor_mode: "sequential"` | refused ("format_version 14 supports only independent-XOR") | MUST refuse |
| 13 | written; `xor_mode` chooses independent (default) or sequential; seed `SHA256(password ‖ salt)` (§4.2) | MAY |
| 12 | written for streaming files (readable); for a NON-streaming file the writer also emits it, but every reader rejects it: the fv-12 schema requires the `streaming` block (**production defect W-4**) | MUST NOT write 12 for a non-streaming file; MAY for streaming |
| 11, 9, 7 | written with a warning; independent shared-salt (11), plain sequential chain (9), chained round salts (7) per Appendix A | MAY |
| 8, 10 | refused unless `allow_insecure_legacy_xor` (sequential-XOR cancellation, Appendix A.4) | MUST NOT |
| < 7 | refused ("read-only") | MUST NOT |
| > 14 | refused ("unknown future format_version") | MUST NOT |

Writer version and on-disk `format_version` are the same value: the
writer has no separate "writer version" and no feature raises the version
above 14. Features that constrain the version: streaming forces 12 or 14
(any other override is replaced by 14); recipient mode is always 7; the
sequential derivation is only reachable at 13 (and 9/7 without an
accumulator, 8/10 refused). Cascade, envelope, hidden containers, PQC
hybrids and recovery slots do not change the version.

**Writer decision table** (what each line writes today for a new file, and
the canonical choice):

| Requested feature | Minimum readable `format_version` | 1.4.x writes | 1.5.x writes | Canonical independent writer |
|---|:--:|:--:|:--:|:--:|
| ordinary one-shot (single cipher) | 3 (Appendix A) … 14 | 14 | 14 | 14 |
| cascade | 8 | 14 | 14 | 14 |
| streaming | 12 | 14 | 14 | 14 |
| cascade over streaming | 12 | 14, 1.4.x salt rule | 14, `cascade_nonce_scheme: 2` | see §14.7 — no form is readable by both lines |
| envelope / recovery slots | any (additive fields); readers of 1.4.8+ | 14 | 14 | 14 |
| hidden container | any (container, not metadata) | 14 | 14 | 14 |
| PQC hybrid | 12 (HKDF key), 14 (transcript binding) | 14 | 14 | 14 |
| recipient mode | 7 (only value) | 7 | 7 | 7 |
| sequential derivation | 13 | 13 (explicit) | 13 (explicit) | MUST NOT (compatibility only) |

### 14.2 Metadata construction and field ordering

The reader authenticates the **literal** `metadata_b64` bytes (§6.1), so
the writer's serialisation is cryptographically observable. A writer MUST
serialise its metadata object exactly once, use those bytes both as the AEAD
associated data and as the bytes written to the file, and MUST NOT mutate
the object between the two uses (§14.8 states the one place where the
reference computes a different AAD, the canonical reduced form of §6.2, and
it too is computed from the final object).

**Serialisation (both lines, every path).** The reference serialises with
Python's `json.dumps(metadata)` using every default:

```
serialise(metadata) = JSON text with
    member separator   ", "   (comma, space)          — NOT the compact "," of §2's canonical form
    key/value separator ": "  (colon, space)
    key order          = insertion order below (no sorting)
    ensure_ascii       = true  (every code point above U+007E written as \uXXXX)
    numbers            = integers only (§2); booleans true/false; no null on current files
    encoded as UTF-8; no trailing newline
metadata_b64 = standard Base64 of that text, RFC 4648 §4 alphabet, '=' padding, no line breaks
file         = metadata_b64 || ":" || payload                     (§3.3; §14.5 / §14.7 say what payload is)
```

Nothing is written before the Base64 text; exactly one `:` separates it
from the payload (the metadata text contains no `:` because Base64 has
none). A writer MUST NOT emit any byte after the payload (RF-1, §3.3: the
trailing LF of older corpora is reader tolerance only). A writer that
serialises differently (compact separators, sorted keys, a different key
order) still produces a valid file — the reader uses the literal bytes — but
it then does not reproduce the §14.17 vectors byte for byte. The
insertion orders below are therefore normative for the deterministic
vectors and SHOULD be followed by a canonical writer; any other order is
reader-valid.

**Top-level members and insertion order.** The reference builds the object
in one of two builders; which one is used decides the order of the tail
members:

```
single cipher, PQC hybrid (metadata builder "v6"):
    format_version, mode, derivation_config, hashes, encryption, [aead_binding], xor_mode, encrypted_at
cascade, streaming (metadata builder "v8"; streaming single-cipher files also use it):
    format_version, mode, derivation_config, hashes, encryption, [aead_binding], encrypted_at, [streaming], xor_mode
recipient mode (§14.11):
    format_version, mode, derivation_config, asymmetric, hashes, encryption, signature
```

`derivation_config` members in order: `salt`, `hash_config`, `kdf_config`.
`aead_binding` is present (and `true`) exactly when the bulk cipher is an
AEAD or a cascade — i.e. on every current symmetric file except Fernet; it is
never written as `false` (§14.14). `xor_mode` is stamped on every file with
`format_version ≥ 11` as `"independent"` and on 13-sequential files as
`"sequential"`; files at 9 or 7 carry none. `encrypted_at` is always
written, as `strftime("%Y-%m-%dT%H:%M:%SZ")` of the UTC wall clock (seconds
precision, literal `Z`); it is informational and MUST NOT be interpreted by a
reader. `mode` is always `"symmetric"` outside §14.11.

1.5.x additionally writes a top-level `archive` object (`type`, `manifest`,
`original_path`) when it encrypts a directory; it is informational, readers
ignore unknown top-level members (the fv-14 schema allows them), and an
independent writer MUST NOT emit it (the directory-archive contract is out
of scope of this document).

**`encryption` members and insertion order.**

```
single cipher:      algorithm, encryption_data, [xchacha_nonce_format = 2]
PQC hybrid (§14.10): algorithm, encryption_data, pqc_public_key, pqc_private_key, pqc_key_salt, pqc_key_encrypted
cascade (§14.6):    cascade = true, cipher_chain, hkdf_hash, cascade_salt, layer_info, total_overhead, pq_security_bits = 128, [xchacha_nonce_format = 2]
streaming, single:  cascade = false, algorithm, encryption_data, pq_security_bits = 128, [xchacha_nonce_format = 2]
envelope additions (§14.8), appended after the members above:
                    wrapped_dek, dek_slot_count, [dek_slots, dek_slots_mac]
pepper additions (§5.6), appended before the envelope members: pepper_wrap_version (and hsm_plugin / hsm_config / pepper_plugin / pepper_name inside the builder)
```

- `algorithm` is the on-disk identifier of §11 exactly (the enum value; a
  cascade file has NO `algorithm` member).
- `encryption_data`: on a PQC hybrid file it is the data cipher and is
  normative (§14.10). On a classical file the reference still writes it —
  its data-cipher option, `"aes-gcm"` unless the caller changed it (the CLI
  writes `"chacha20-poly1305"` for `xchacha20-poly1305` files) — and no
  reader consults it. **[canonical choice]** a writer MAY omit it on
  classical files; if present it MUST be one of the data-cipher identifiers
  of §14.10. The §14.17 vectors carry the reference's `"aes-gcm"`.
- `xchacha_nonce_format` MUST be present with the integer `2` whenever the
  data cipher is `xchacha20-poly1305` or a cascade layer is (§14.5, §14.6),
  and MUST be absent otherwise. Position: 1.5.x places it immediately after
  the cipher members (before any envelope member); 1.4.x appends it after
  the envelope members. The two orders differ only on envelope files with an
  XChaCha bulk cipher or layer (W-7); **[canonical choice]** the 1.5.x
  position.
- `pq_security_bits` is written as the integer `128` by the "v8" builder
  (cascade and streaming files) and not at all by the "v6" builder. It is
  informational; a writer MAY omit it and MUST NOT write a non-integer.
- `layer_info` / `total_overhead`: §14.6.

**`hash_config` and `kdf_config`: canonical sparse shape [canonical choice].**
The reference library writes exactly the entries its caller supplies (the
1.4.x CLI supplies every stage and every KDF, disabled ones included, when
called with explicit per-stage options — the shape of §13.1 — and a smaller
template-defined set otherwise; 1.5.x omits `whirlpool` and `pbkdf2`
entirely). Every such shape is reader-valid (§5.1, F-8). A conforming writer
MUST emit the sparse form:

```
hash_config = { <stage>: {"rounds": n} for every stage with n >= 1 }        stage ∈ {sha256, sha512, sha3_256, sha3_512, blake2b, blake3, shake256}
kdf_config  = { <kdf>: {"enabled": true, ...parameters, "rounds": r} for every KDF that is applied }
```

- stage entries use the object form `{"rounds": n}` (the bare-integer form
  is reader-only); a stage with zero rounds is omitted; the names
  `sha384`, `sha224`, `sha3_384`, `sha3_224`, `blake2s`, `shake128` MUST
  NOT appear (both writers refuse rounds > 0 for them: "no key-derivation
  path executes the stage"; the 1.4.x CLI still records them at 0 — reader
  tolerance); `whirlpool` MUST NOT appear (1.5.x refuses to write and to
  read it);
- KDF entries carry `enabled: true` and their parameters exactly as §5.2
  consumes them, in this member order (the order the reference CLI uses):

  | KDF | members in order | notes |
  |---|---|---|
  | `argon2` | `enabled, time_cost, memory_cost, parallelism, hash_len, type, rounds` | `hash_len` and `type` are informational (§4); `rounds ≥ 1` — the writer refuses 0 |
  | `scrypt` | `enabled, n, r, p, rounds` | `rounds` is ignored by the derivation (one scrypt call); the writer accepts any integer, canonical writers emit `1` … the reference fixtures carry `10` |
  | `balloon` | `enabled, time_cost, space_cost, parallelism, rounds` | `space_cost` MUST be present at v14 (the reader refuses its absence); `rounds` and `parallelism` ignored by the independent derivation (A-9); `delta` is never written (reader default 4) |
  | `hkdf` | `enabled, rounds, algorithm, info` | `algorithm` is informational (the derivation always uses SHA-256, §5.2); `info` is the derivation input; HKDF alone is refused (§14.4) |
  | `randomx` | `enabled, rounds, mode, height, hash_len` | `rounds ≥ 1` (writer refuses 0); `hash_len` is consumed (§4) |
  | `pbkdf2` | — | MUST NOT be written (§14.4) |

- a disabled KDF is omitted. The reference writers emit `{"enabled": false,
  …stale parameters}` entries when their caller passes them; readers ignore
  them (§4) and a canonical writer MUST NOT rely on them.
- `kdf_flag_variant` MUST NOT be written (it only describes sequential files
  with a `pbkdf2` stage; 1.4.x records `"loud"` on such files, 1.5.x never
  writes the member).
- No other member is written under `derivation_config` except
  `keystore_id` (keystore-wrapped PQC keys, out of scope).

**Schema validation.** Neither line validates the metadata against the JSON
schemas before writing (`validate_metadata` has no caller on the write path);
every §14.15 "broken production combination" is a consequence. A conforming
writer SHOULD validate its finished object against the schema of the
`format_version` it writes (`openssl_encrypt/schemas/metadata_v14_schema.json`)
before emitting bytes, and MUST apply the refusal rules of §14.16.

### 14.3 Random-value generation

Every value below MUST come from a cryptographically secure random
generator (the reference draws all of them from Python's `secrets` module,
i.e. the operating-system CSPRNG; the Fernet token IV comes from the same
source inside the Fernet library). Lengths are exact. "Unique" means never
repeated for the same key; "unpredictable" means an attacker who sees the
file must not be able to guess the next value. Deterministic values are
permitted ONLY in the test-vector mode of §14.17 and MUST NOT exist in a
production writer.

| Value | Length (bytes) | Where it lands | Requirement |
|---|:--:|---|---|
| derivation salt (`derivation_config.salt`) | 16 | metadata; also the hidden-container salt (§14.12) | unique per file |
| single-cipher nonce (§14.5) | 12 aes-gcm / aes-gcm-siv / chacha20-poly1305; 16 aes-siv (stored, unused); 24 xchacha20-poly1305; 32 threefish-512; 64 threefish-1024; none for fernet | payload prefix | unique per key (the key is per file, so per file) |
| Fernet token IV | 16 | inside the Fernet token | unique per key |
| cascade salt (`encryption.cascade_salt`) | 32 | metadata | unique per file; the layer nonces are DERIVED from it and the master key (§14.6), never drawn |
| streaming nonce prefix (`streaming.nonce_prefix`) | 16 | metadata | unique per key; chunk nonces are derived (§7.3) |
| DEK (envelope, §14.8) | 32 | wrapped in metadata; never stored in clear | unpredictable, unique |
| DEK wrap nonce | 12 | `wrapped_dek` prefix | unique per wrap key; a re-wrap (slot add/remove) draws a fresh one |
| recovery-slot salt (every slot type) | 16 | `slot.params.salt` | unique per slot |
| recovery-slot wrap nonce | 12 | `slot.wrap` prefix | unique per slot |
| recovery code (raw) | 32 | never stored; shown to the user as Base32 text (§14.9) | unpredictable |
| Shamir secret (1.5.x) | 32 | never stored; split into share files | unpredictable |
| Shamir polynomial coefficients (1.5.x) | one byte in 0..255 per byte of secret and per degree 1..k-1 | share files | unpredictable |
| PQC key salt (`pqc_key_salt`) | 16 | metadata; consumed by nothing (§9.1) | drawn anyway; MUST be present |
| PQC private-key wrap nonce | 12 | `pqc_private_key` prefix | unique |
| PQC data-cipher nonce | 12 (all data ciphers) — plus 32 / 64 for the 1.5.x Threefish data ciphers (§14.10) | payload after the KEM ciphertext | unique per data key |
| KEM encapsulation randomness, KEM key pair, signature randomness | inside liboqs | — | the library's CSPRNG; not injectable |
| recipient bulk password (§14.11) | 32 (raw bytes, used as the password) | never stored | unpredictable |
| recipient payload nonce | 12 | payload prefix | unique |
| recipient per-recipient wrap nonce | 12 | `encrypted_password` prefix | unique per recipient entry |
| hidden-container nonce | 24 | offset 16 | unique per hidden salt |
| hidden keyless decoy `auth` | 16 | offset 44 + L | unpredictable (indistinguishability), never verified |
| hidden keyed `auth` | 16 | offset 44 + L | the Poly1305 tag, not random |

There are no padding, whitening or filler bytes anywhere else in the format
(the hidden header is not padded, §14.12), so the table is complete: a
writer that draws exactly these values and nothing else is a complete
writer. The reference additionally draws values that never reach the file
(timing jitter, a 16-byte IV that the independent derivation computes and
discards); they are irrelevant to conformance.

### 14.4 Key derivation inputs

A writer derives the bulk key (or the envelope KEK) with **exactly** the
reader's derivation: the reference calls the same
`generate_key_independent_xor` / `generate_key` functions on both sides with
the same arguments (the only reader-side difference is a provenance flag on
the parsed configuration). The writer's job is therefore to *choose* the
inputs of §5.1 and record them:

1. `salt` — 16 fresh random bytes (§14.3).
2. `password` — the UTF-8 bytes the application received, unnormalised (§2).
3. `hash_config` / `kdf_config` — the canonical sparse shape of §14.2. The
   reference's default (library and CLI, both lines: the STANDARD template)
   is `sha3_512 × 10 000`, `blake3 × 10 000`, `argon2 (time 3, memory 65 536
   KiB, parallelism 4, rounds 10)`, `randomx (light, height 1, rounds 10)`;
   its `--quick` template is `sha256 × 1000`, `sha3_512 × 10 000`, `argon2
   (time 2, memory 32 768, parallelism 2, rounds 1)`. This document fixes no
   work factor: a writer chooses parameters under its own policy, subject to
   the refusals below.
4. `pepper` — only with a hardware/remote pepper plugin (§5.6, out of scope
   for an independent writer).
5. `format_version` — 14 (§14.1); `xor_mode` — independent.

Then `K` = the XOR of the §5.2 components over the stages and KDFs recorded,
and `key` = the §5.5 independent-path transform for the algorithm (SHA-256
for the 32-byte AEADs and PQC hybrids, SHA-512 for aes-siv, HKDF expansion
for Threefish, `urlsafe_b64(K)` for Fernet, `K` raw ONLY for a cascade master
key).

**Envelope KEK versus cascade master key [corrected in 1.4.1].** These are the
two cases in which the derived value keys something other than the bulk
cipher directly, and they differ:

```
cascade file (§14.6):   master_key = K                       (raw; no §5.5 transform)
envelope file (§14.8):  KEK        = key = FINAL(K)          (the §5.5 transform of the BULK cipher's algorithm,
                                                             computed with the bulk cipher's key_length: SHA-256(K) for
                                                             aes-gcm / aes-gcm-siv / chacha20-poly1305 / xchacha20-poly1305,
                                                             SHA-512(K) for aes-siv (K is 64 bytes), K raw for a cascade bulk cipher)
                        wrap_key   = HKDF-SHA256(ikm = KEK, salt = none, info = b"openssl_encrypt.envelope.dek-wrap.v1", len = 32)   (§8.1)
```

This is exactly §8.1 ("KEK = §5 key derived from the password"); spec 1.4's
wording "`K` raw for … an envelope KEK" was wrong and is withdrawn. The
published vectors pin it: §13.43 (`key` `18beca25…`, `envelope.wrap_key`
`9892f767…`) and §13.42 (aes-siv, the 64-byte `key` `92002127…`,
`envelope.wrap_key` `498602ba…`) are reproduced only from `key`, not from
`K`.

**Writer refusals on the derivation (both lines, verified):**

- `argon2` or `randomx` with `rounds < 1` on the independent path
  ("rounds must be an integer ≥ 1");
- **[added 2026-12-20, gitlab#386]** the `fernet` algorithm together with
  an enabled `hkdf` entry on the sequential path: with that stage the final
  transform leaves the key as `K` (§5.5), which Fernet cannot take. No such
  file exists; the reference refuses before anything is written
  (`--use-xor-composition --enable-hkdf` with the default algorithm) and
  names the ways out (another algorithm, no hkdf stage, the independent
  path);
- **[added 2026-12-18, gitlab#391]** on the sequential path, an enabled
  `argon2`, `balloon`, `scrypt`, `hkdf` or `randomx` entry whose `rounds`
  is present and not an integer ≥ 1: the stage's loop would not run while
  the header records the stage as enabled (the mirror of the next rule).
  An absent member is the default of one round. The reference refuses
  before anything is written (`--hkdf-rounds 0` with
  `--use-xor-composition`, a template, `encrypt --for`);
- **[added 2026-12-16, gitlab#337]** `scrypt`, `balloon` or `hkdf` with
  `rounds > 1` on the independent path: the derivation runs each exactly
  once and never reads the member (§5.2), so a larger value would record a
  work factor never applied — the KDF analogue of the unapplied hash stages
  below. `rounds` 0, 1 or absent are accepted (any other value, a negative
  one included, is refused - gitlab#390) and the reference CLI records 1
  (its CLI fills 1 implicitly — also under `--kdf-rounds` — and refuses an
  explicit `--scrypt-rounds` / `--balloon-rounds` / `--hkdf-rounds` above 1
  unless `--use-xor-composition` selects the sequential path, where the
  value is a real loop; a template's larger value is recorded as 1 on the
  independent path and kept for the sequential one; `rekey` follows the
  topology of the file it writes). The
  reader still accepts any value (§5.1); the §14.17 vectors predate this
  rule and keep `rounds: 10`, reproduced by the reference only through its
  test-only `encrypt_file(_test_only_allow_unapplied_kdf_params=True)` override;
- **[added 2026-12-17, gitlab#387]** an enabled `hkdf` entry whose
  `algorithm` is present and not `sha256` on the independent path: the stage
  is always HKDF-SHA256 there (§5.2). Absent or `sha256` is accepted; the
  reference CLI refuses an explicit `--hkdf-algorithm` other than sha256
  and records `sha256` for a template that names another hash. On the
  sequential path the member selects the hash (§5.5): any of
  `sha224` / `sha256` / `sha384` / `sha512` may be emitted, and the
  reference refuses any other name there (its chain would run SHA-256 for
  it). **[added 2026-12-18, gitlab#389]** Both independent-path rules hold
  for every newly written header, including the one an envelope DEK
  re-wrap (rekey without re-encryption, §8.1) writes: a writer that copies
  `derivation_config` from the source MUST set such members to `1` /
  `sha256` there and derive the new KEK from the header it writes;
- an unapplied stage with rounds > 0 (`sha384`, `sha224`, `sha3_384`,
  `sha3_224`, `blake2s`, `shake128`; on 1.5.x also `whirlpool`);
- HKDF as the only KDF ("HKDF does not stretch passwords"): at least one of
  argon2, scrypt, balloon, randomx or a hash-round stage MUST be active;
- Balloon without `space_cost` at v14 (the reader refuses the legacy
  fallback);
- `format_version ≥ 14` with the sequential derivation.

**Combinations a writer MUST NOT emit although a reader accepts them:**

- `pbkdf2` (any form): 1.5.x neither writes nor reads a sequential file with
  `pbkdf2` rounds > 0 (§12); on the independent path the member is inert.
  Releases 1.4.0–1.4.9 recorded `{"pbkdf2": {"rounds": n}}` on
  independent-path files (v11, v12, v14, and v13 with
  `xor_mode: "independent"`) when asked, without applying it: such a header
  claims PBKDF2 rounds its key never received. From 1.4.10 no writer emits
  the member for a new derivation (a request for it is refused or the
  count is dropped with a warning; adding or removing a recovery slot
  re-wraps under the existing derivation and keeps the header's record
  as it is), and a reader MUST ignore it on the independent path —
  it MUST NOT run PBKDF2 for it and MUST NOT take it for key stretching.
  1.4.x applies it on 13-sequential files (`kdf_flag_variant: "loud"`
  recorded); a canonical writer emits neither;
- an empty derivation (`hash_config: {}`, `kdf_config: {}`): the reference
  writes and reads it (`key = SHA256(SHA256(seed))`-class derivations with no
  stretching); a conforming writer MUST refuse it and SHOULD refuse any
  configuration without a memory-hard or iterated component;
- `whirlpool` rounds (1.4.x-only stage);
- the sequential derivation at `format_version` 13, and explicit 11 / 9 / 7:
  compatibility writer only (§14.1). A sequential no-KDF file with
  `xchacha20-poly1305`, `aes-gcm-siv` or `aes-ocb3` cannot be produced at
  all (§5.5 A-2, the writer fails);
- `format_version` 9 with `aes-siv` and a scrypt / Balloon stage: 1.4.x
  writes an AES-128-SIV file (gitlab#311); prohibited.

### 14.5 Single-cipher encryption

The forward operation of §7.1. Inputs: `key` (§14.4), the plaintext, the
AAD (`metadata_b64` of §14.2 for every AEAD; none for Fernet). Output: the
blob that becomes the payload — `standard_b64(blob)` in a standard container,
`blob` itself as the body of a hidden container.

| `algorithm` | draw | library operation (the reference's exact call) | blob |
|---|:--:|---|---|
| `aes-gcm` | nonce 12 | `AES-256-GCM.encrypt(nonce, plaintext, aad)` (16-byte tag appended by the primitive) | `nonce ‖ ct ‖ tag` |
| `aes-gcm-siv` | nonce 12 | `AES-256-GCM-SIV.encrypt(nonce, plaintext, aad)` (RFC 8452) | `nonce ‖ ct ‖ tag` |
| `aes-siv` | filler 16 | `AES-SIV(key64).encrypt(plaintext, [aad])` — the 16 random bytes are NOT passed to the primitive; with no AAD the component list is `None`, never `[]` or `[b""]` | `filler(16) ‖ SIV(16) ‖ ct` |
| `chacha20-poly1305` | nonce 12 | IETF `ChaCha20-Poly1305.encrypt(nonce, plaintext, aad)` | `nonce ‖ ct ‖ tag` |
| `xchacha20-poly1305` | nonce 24 | `subkey = HChaCha20(key, nonce[0:16])`; `ChaCha20-Poly1305(subkey).encrypt(4 zero bytes ‖ nonce[16:24], plaintext, aad)` — nonce format 2, the inverse of §7.1.1 "format 2" | `nonce(24) ‖ ct ‖ tag` |
| `fernet` | (IV 16 inside the token) | `Fernet(urlsafe_b64(key)).encrypt(plaintext)` — version 0x80, 64-bit big-endian timestamp = current Unix time, IV, AES-128-CBC/PKCS7, HMAC-SHA256; no AAD | the Fernet token (URL-safe Base64 text) — it is Base64-encoded AGAIN by the container |
| `threefish-512` | nonce 32 | Threefish-512-CTR + Poly1305 of §7.1.3 in the forward direction: `ct_i = pt_i XOR keystream_i` with the corrected counter placement, `tag` over `pad16(aad) ‖ pad16(ct) ‖ len` | `nonce(32) ‖ ct ‖ tag(16)` |
| `threefish-1024` | nonce 64 | same, 128-byte block | `nonce(64) ‖ ct ‖ tag(16)` |
| `aes-ocb3`, `camellia` | — | MUST NOT be written: 1.4.x blocks them for new encryption (deprecation gate), 1.5.x has removed them; read-only (§7.1) | — |

Every AEAD receives the AAD as the literal `metadata_b64` bytes (§6.1) —
never re-serialised, never the hidden-container header bytes themselves
(for a hidden file the AAD is `b64(header_bytes)`, §3.4, which is the same
text). The reference writes the 12-byte nonces of `aes-gcm` and
`chacha20-poly1305` exactly; the 16-byte stored form the reader tolerates is
produced only by a legacy test hook of the reference (a 16-byte draw of
which the first 12 are used when it detects a test runner) and a conforming
writer MUST NOT emit it. The AES-SIV filler is random and unauthenticated
(the reader discards it; §14.17 vector wk02 is decryptable with the filler
altered); a writer MUST still draw it, because the reader's 16-byte layout
is fixed for current files.

Key lengths as §5.4: 32 bytes for the 12-byte-nonce AEADs, XChaCha and
Fernet (before the URL-safe text), 64 for aes-siv and threefish-512, 128
for threefish-1024. The XChaCha subkey and ChaCha nonce are computed from
the stored 24 bytes exactly as §7.1.1 states; a writer MUST NOT produce
either nonce-format-1 construction (1-S, 1-C, 1-T) — no current writer does.

### 14.6 Cascade encryption

The forward operation of §7.2, verified in `cascade.CascadeEncryption.encrypt`
(identical on both lines):

```
inputs:  master_key = K (raw 32 bytes, §14.4);  chain = cipher_chain (2 … n entries, §11 registry names or aliases)
         hkdf_hash (default "sha256");  cascade_salt = 32 random bytes;  aad = metadata_b64;  v = 14
1. (key_i, nonce_i) for i in 0 .. n-1  = derive_layer_keys(master_key, cascade_salt) exactly as §7.2
   (layer_salt_i = HKDF(cascade_salt, info "cascade:salt:i"); key_i and nonce_i from master_key and the
    LITERAL chain string; nonce_size(aes-256-siv) = 0)
2. data = plaintext
3. for i from 0 to n-1:                                  (index 0 is the innermost layer, applied first)
       data = layer_encrypt(chain[i], key_i, nonce_i, data, aad)
          AEAD layers:      nonce_i ‖ AEAD.encrypt(key_i, nonce_i, data, aad)     — the DERIVED nonce is the stored prefix
          aes-256-siv layer: AES-SIV(key_i).encrypt(data, [aad])                  — no prefix (nonce_size 0), blob = SIV ‖ ct
          xchacha layer:    24-byte derived nonce_i, HChaCha20 construction (format 2)
          threefish layer:  32 / 64-byte derived nonce_i, §7.1.3 forward
   every layer receives the same aad (v >= 12); the whole previous blob, nonce prefix included, is the next plaintext
4. payload blob = data                                    (the outermost layer's blob)
```

No random value is drawn per layer: the per-layer nonces are the HKDF
outputs of §7.2, unique because `cascade_salt` is unique per file and the
master key is per file. The layer AAD is the file's `metadata_b64`
(including for the innermost layer).

**Chain policy.** The chain MUST have at least two entries (the writer
refuses one). Members MUST be registry ciphers of §11 (`aes-256-gcm`,
`aes-256-gcm-siv`, `aes-256-siv`, `chacha20-poly1305`, `xchacha20-poly1305`,
`threefish-512`, `threefish-1024` or their aliases); `fernet`, `camellia`
and `aes-ocb3` are refused (never registered / removed). Duplicate members
are accepted by both writers (the diversity check only warns) — a writer
SHOULD NOT emit them. The strings are stored **as given**: the reference
stores the user's literal names (§13.37 uses aliases), and the HKDF `info`
strings contain those literal bytes, so a writer MUST derive with the same
strings it stores. **[canonical choice]** a new writer SHOULD store the
canonical registry names of §11.

**`hkdf_hash`.** Both writers accept `sha256`, `sha384`, `sha512`,
`sha3-256`, `sha3-384`, `sha3-512`, `blake2b`, `blake2s` and derive with the
named hash, but the reader's fv-14 schema enumerates only `sha256`,
`sha384`, `sha512`, `sha3-256`, `blake2b` (identical on both lines; §11
corrected in 1.4): a file with `sha3-384`, `sha3-512` or `blake2s` is
written and then rejected by every current reader (**production defect
W-15**). A conforming writer MUST emit one of the five schema values and
SHOULD emit `sha256`.

**Metadata.** `encryption` = `{cascade: true, cipher_chain: [literal
strings], hkdf_hash, cascade_salt: b64(32 bytes), layer_info: [{cipher:
<canonical registry name>, key_size: 32|64|128, tag_size: 16} per layer, in order],
total_overhead: 16 × n, pq_security_bits: 128}` followed by
`xchacha_nonce_format: 2` when a layer is XChaCha (§14.2).

**Three strings per layer [corrected in 1.4.1].** For a chain entry the writer
received as `c` (an alias is allowed, §11):

| Where | String | Example for the entry `aessiv` |
|---|---|---|
| `cipher_chain[i]` | the LITERAL string `c`, exactly as given | `"aessiv"` |
| HKDF `info` of §7.2 (`cascade:key:`, `cascade:nonce:`) | the LITERAL string `c` (the reader derives with the on-disk string, A-4) | `b"cascade:key:aessiv"` |
| primitive, key / nonce / tag sizes | resolved through the alias table of §11 | AES-256-SIV, 64 / 0 / 16 |
| `layer_info[i].cipher` | the CANONICAL registry name after alias resolution (§11) | `"aes-256-siv"` |

Spec 1.4 wrote `<literal string>` for `layer_info[i].cipher`; the
deterministic vector wk10 (`cipher_chain` `["aes-gcm", "aes-siv",
"xchacha20-poly1305"]`, `layer_info` ciphers `aes-256-gcm`, `aes-256-siv`,
`xchacha20-poly1305`) and both production writers carry the canonical name.
`layer_info` and `total_overhead` remain informational for the reader
(§7.2: a reader MUST NOT trust them for parsing or key derivation); the
writer computes them from the registry sizes, never the other way round,
and the cascade key / nonce derivation of §7.2 is unchanged. The cascade
file carries no `algorithm` member. The reference library requires the
caller to request the cascade key derivation (`algorithm = "cascade"`); a
cascade flag together with a single-cipher algorithm derives a single-cipher
key for a file the reader keys as a cascade (**W-16**, unreadable) — an
independent writer keys a cascade file with the raw 32-byte `K`.

### 14.7 Streaming encryption

The forward operation of §7.3 (`streaming.StreamingEncryptor.encrypt_file`,
identical framing on both lines).

**When.** The reference streams when the input is larger than a threshold
(default 10 MiB, caller-selectable) and the algorithm is streamable; a
zero-length input is never streamed (`chunk_count` would be 0, and the
reference falls back to the one-shot form). A writer MAY stream any input of
at least one byte. Streamable algorithms: `aes-gcm`, `aes-gcm-siv`,
`aes-siv`, `chacha20-poly1305`, `xchacha20-poly1305`, `threefish-512`,
`threefish-1024` and cascade; `fernet` (and Camellia) never; PQC hybrids
never; `aes-ocb3` streaming files exist from 1.4.x (read-only on 1.5.x)
and MUST NOT be written.

**Parameters.** `chunk_size` is the plaintext bytes per chunk; the reference
default is 1 048 576. The reader's schema bounds it to **1024 … 67 108 864**
and the reference writer does not validate it (a smaller value is written
and every reader then rejects the file, **W-19**): a writer MUST refuse a
`chunk_size` outside the bounds. `chunk_count = ceil(len(plaintext) /
chunk_size)` is computed from the input size BEFORE any chunk is encrypted
and written into the metadata; the metadata is therefore final before the
first chunk, and its `metadata_b64` (or, for an envelope, `envelope_aad`) is
the `aad_prefix` of every chunk.

```
nonce_prefix = 16 random bytes;  key = §14.4 key (or the DEK, §14.8)
header = metadata_b64 || ":"                           (standard container; hidden container: §14.12)
body   = "OESC" || uint32_le(1)
for i in 0 .. chunk_count-1:
    pt_i    = the next chunk_size plaintext bytes (the last chunk is shorter unless the size is a multiple)
    nonce_i = HKDF-SHA256(ikm = nonce_prefix || uint32_be(i), salt = nonce_prefix,
                          info = b"oesc-chunk-nonce:" || uint32_be(i), len = nonce_size)      (§7.3; xchacha: 24, aes-siv: 16 then discarded, cascade: 12)
    aad_i   = aad_prefix || b":" || uint32_be(i) || b":" || uint32_be(chunk_count)
    ct_i    = AEAD.encrypt(key, nonce_i, pt_i, aad_i)              (chunk stores NO nonce; xchacha uses the format-2 construction)
              aes-siv: AES-SIV(key).encrypt(pt_i, [aad_i])          (nonce_i computed and discarded; ct_i = SIV || ct)
              cascade: see below
    body   += uint32_le(i) || uint32_le(len(ct_i)) || ct_i
    tags   += ct_i[-16:]
hmac_key = HKDF-SHA256(ikm = key, salt = none, info = b"openssl_encrypt-streaming-hmac-key", len = 32)
body   += uint32_le(chunk_count) || HMAC-SHA256(hmac_key, tags)
file    = header || body                                (raw bytes after the ':', no Base64)
```

Metadata: `streaming = {enabled: true, chunk_size, chunk_count, nonce_prefix:
b64(16 bytes)}` — the fv-14 schema allows no other member on 1.4.x — plus,
on 1.5.x cascade files only, `cascade_nonce_scheme: 2`. The reference writes
the header, then every chunk in order, then the trailer, directly to the
output file (it does not stage the stream in a temporary file; the reader's
temp-file-and-rename is a reader safety rule, §7.3).

**Cascade over streaming.** Each chunk is one §14.6 cascade under
`master_key = key` and the chunk AAD; the per-chunk cascade salt differs by
line and the two forms are mutually unreadable (§7.3):

| Writer | metadata | cascade salt for chunk i |
|---|---|---|
| 1.4.x (only form it writes) | `cascade_nonce_scheme` absent | `cascade_salt ‖ nonce_i` with `nonce_i` the 12-byte derived chunk nonce (nonce_size 12 for cascade) — the 44-byte string is the `derive_layer_keys` salt input |
| 1.5.x (only form it writes) | `cascade_nonce_scheme: 2` | `HKDF-SHA256(ikm = cascade_salt ‖ uint32_be(i), salt = cascade_salt, info = b"oesc-cascade-chunk-salt:" ‖ uint32_be(i), len = 32)`; the 12-byte `nonce_i` is derived and unused |

Neither line can write the other's form, and the 1.4.x reader rejects the
1.5.x member at the schema. **[canonical choice]** an independent writer
MUST NOT emit a cascade-over-streaming file unless it targets one known
reader line, in which case it MUST use that line's rule and discriminator
exactly (vectors wk13 / wk14). A single-cipher streaming file is readable by
both lines and is the portable choice.

### 14.8 Envelope construction

The forward operation of §8.1, in the order the reference performs it
(`encrypt_file`, envelope block; identical on both lines):

```
1. DEK = 32 random bytes                                                     (always 32, every bulk cipher)
2. KEK = §14.4 derivation of the password with the file's derivation_config, key_length of the BULK cipher
3. slots = §14.9 slot list for the requested credentials (each slot draws its salt and wrap nonce and wraps DEK)
4. count = len(slots)
   wrap_key = HKDF-SHA256(ikm = KEK, salt = none, info = b"openssl_encrypt.envelope.dek-wrap.v1", len = 32)
   wrap_aad = b"openssl_encrypt.envelope.wrapped-dek.slot-count.v1|" || ascii(count)          (ALWAYS present: count 0 is written)
   plain bulk cipher:   wrapped_dek = nonce(12 random) || AES-256-GCM.encrypt(wrap_key, nonce, DEK, wrap_aad)
   cascade bulk cipher: cascade_wrap_salt = 32 random bytes   (FRESH for every wrap of the DEK — gitlab#319: the cascade derives
                                                                each layer's key AND nonce from it; a fixed salt reuses (key, nonce)
                                                                as soon as the DEK is re-wrapped under the same KEK)
                        wrapped_dek = CascadeEncrypt(DEK, master_key = wrap_key, master_salt = cascade_wrap_salt,
                                       chain = cipher_chain, hkdf_hash, format_version = 12, xchacha_nonce_format = 2, aad = wrap_aad)   (§14.6 forward)
5. dek_slots_mac = HMAC-SHA256(HKDF-SHA256(DEK, none, b"openssl_encrypt.envelope.slot-set-mac.v1", 32),
                               JSON(slots, sort_keys, separators (",", ":"), ensure_ascii))          only when count > 0
6. metadata = §14.2 object; under encryption append wrapped_dek = b64, dek_slot_count = count,
              then (cascade) cascade_wrap_salt = b64, then (count > 0) dek_slots = slots, dek_slots_mac = b64;
              aead_binding = true; hashes = {}
7. bulk_aad = envelope_aad(metadata)                (§6.2: computed from the FINAL object of step 6 — after every envelope
                                                     member, xor_mode and xchacha_nonce_format are in place; the reduced
                                                     form drops derivation_config and the five envelope members, keeps
                                                     everything else including streaming and encrypted_at)
8. payload = bulk encryption of the plaintext with key = DEK (32 bytes, used as-is: no §5.5 transform) and aad = bulk_aad:
              §14.5 (single), §14.6 (cascade master_key = DEK), §14.7 (streaming, aad_prefix = bulk_aad)
9. file = metadata_b64 || ":" || payload                (metadata_b64 is the serialisation of the same object)
```

There is no circularity: `wrapped_dek` and the slots are inserted before
the AAD is computed, and the AAD excludes exactly those members and the
derivation config, so a later slot add/remove (which re-wraps the DEK under
the same KEK with the new count — a fresh 12-byte nonce for the plain wrap, a
fresh `cascade_wrap_salt` for the cascade wrap — and recomputes the MAC)
leaves the bulk AAD — and the bulk ciphertext — unchanged. The cascade salt
MUST be redrawn on every rewrap (slot add/remove and rekey): the same KEK
wrapping the same DEK under a reused salt reuses every layer's (key, nonce)
(gitlab#319). Writers that still emit the fixed legacy salt without the field
are non-conforming from spec 1.5.0 on; readers keep accepting such files.

**Bulk ciphers.** `aes-gcm`, `aes-gcm-siv`, `chacha20-poly1305`,
`xchacha20-poly1305`, `aes-siv` (the 32-byte DEK is the AES-SIV key,
AES-128-SIV halves — §13.42, wk15/wk02-class vectors) and cascade
(`wrapped_dek` is a cascade blob; vector wk16). `fernet`, `threefish-512`
and `threefish-1024` are refused by both writers (the DEK cannot key them:
"Fernet key must be 32 url-safe base64-encoded bytes"; the Threefish
extension rejects a 32-byte key) — a writer MUST refuse them. Envelope over
streaming is written by both lines (vector wk17): `streaming.aad_prefix =
bulk_aad`. Envelope with a PQC hybrid bulk cipher is not a supported
combination (the PQC path derives its own data key from the KEM) and MUST
NOT be attempted.

### 14.9 Recovery-slot creation

Every slot is `{id, type, wrap, params}` in that member order, appended to
`dek_slots` in creation order (the list order is authenticated by the MAC).
The wrap is the §8.2 wrap: `slot_wrap_key = HKDF-SHA256(slot_KEK, none,
b"openssl_encrypt.envelope.dek-wrap.v1", 32)`; `wrap = b64(nonce(12 random)
‖ AES-256-GCM.encrypt(slot_wrap_key, nonce, DEK, aad = none))` — no
associated data, unlike the primary wrap.

**`id`.** At creation together with the file: `"<type>-<index>"` with the
zero-based position of the credential in the request (`passphrase-0`,
`recovery_code-1`, `pqc-2`, `shamir-0`). Slots added later to an existing
file get `"<type>-<8 lowercase hex digits>"` (random). Readers never
interpret the id beyond uniqueness; a writer MUST keep ids unique within the
file.

| `type` | draws | slot KEK | `params` (member order) |
|---|---|---|---|
| `passphrase` | salt 16 | `Argon2id(secret = passphrase UTF-8, salt, time_cost, memory_cost, parallelism, hash_len = 32)`; writer defaults **time 3, memory 65 536 KiB, parallelism 4** (library-configurable within the reader bounds of §8.2; the CLI always uses the defaults) | `{salt: b64, argon2: {time_cost, memory_cost, parallelism}}` |
| `recovery_code` | raw code 32 (once, shown to the user), salt 16 | `HKDF-SHA256(ikm = raw code bytes, salt, info = b"openssl_encrypt.envelope.recovery-code-kek.v1", 32)` | `{salt: b64}` — the code is never stored |
| `pqc` | salt 16 | `(encapsulated_key, shared) = ML-KEM-encapsulate(kem_algorithm, recipient public key)`; `HKDF-SHA256(shared, salt, b"openssl_encrypt.envelope.pqc-recipient-kek.v1", 32)` | `{salt, kem_algorithm, encapsulated_key: b64, [key_id]}` — `key_id` is a caller-supplied opaque string, omitted when none |
| `shamir` (1.5.x only) | secret 32, coefficients | `HKDF-SHA256(secret, salt, b"openssl_encrypt.envelope.shamir-secret-kek.v1", 32)`; the secret is split into `num_shares` share files with `threshold` (§8.2 share format; x = 1 … n; coefficients random in GF(2^8); the share documents' JSON whitespace and the textual rendering of `created_at` are non-normative, §8.2) | `{salt, shamir: {threshold, num_shares, [key_id]}}`; 1.4.x cannot create or unlock the slot |

**Recovery-code text form (normative for interoperability of the user
credential).** `text = Base32(raw 32 bytes)` per RFC 4648 §6 (uppercase
alphabet `A–Z2–7`), with the trailing `=` padding REMOVED (52 characters),
then split into groups of 5 characters joined by `-`:
`XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XX` (11 groups,
the last of 2). The reader normalises case, strips every non-alphabet
character and re-pads (§8.2), so the grouping is presentation only, but a
writer that shows a code MUST show this form (vector wk19 carries the exact
code for its slot).

**Slot-set MAC** — computed once over the complete list after every slot of
the operation has been appended (§14.8 step 5); emitted only when the list
is non-empty; `dek_slot_count` is always emitted (0 included).

### 14.10 PQC hybrid encryption

The forward operation of §9.1 (`pqc.PQCipher.encrypt`; the private-key wrap
in the `DO NOT CHANGE` block of `encrypt_file`). `algorithm` is one of the
current hybrid ids of §11: `ml-kem-512-hybrid`, `ml-kem-768-hybrid`,
`ml-kem-1024-hybrid`, `ml-kem-512-chacha20`, `ml-kem-768-chacha20`,
`ml-kem-1024-chacha20`. The `-chacha20` suffix has NO effect on the bytes:
the data cipher is always `encryption_data` (the reference CLI sets
`chacha20-poly1305` for those ids; the library default is `aes-gcm`).

```
1. (pk, sk) = ML-KEM key pair of the mechanism (§9.1 step 3), from liboqs (a writer MAY reuse a caller-supplied pair)
2. key      = §14.4 key for the algorithm id (key_length 32, SHA-256 transform)
3. private-key wrap (MUST — the writer never stores an unwrapped key):
       pqc_key_salt = 16 random bytes                (stored, consumed by nothing)
       kk           = SHA3-256(key)
       pqc_private_key = nonce(12 random) || AES-256-GCM.encrypt(kk, nonce, sk, aad = none)
       pqc_public_key  = pk;   pqc_key_encrypted = true
4. (encaps, ss) = ML-KEM-encapsulate(pk)
5. dk = HKDF-SHA256(ikm = ss, salt = none, len = 32,
                    info = b"openssl_encrypt.kem.v14|" || kem_name || b"|" || encryption_data || b"|ct=" || SHA256(encaps))   (v14; §9.1 step 6)
6. nonce = 12 random bytes;   aad = metadata_b64 (§14.2)
   aes-gcm / aes-gcm-siv / chacha20-poly1305:  ct = AEAD.encrypt(dk, nonce, plaintext, aad)
   xchacha20-poly1305:                          ct = ChaCha20-Poly1305.encrypt(dk, nonce, plaintext, aad)   — the 12-byte nonce is used
                                                DIRECTLY (no HChaCha20): the "xchacha" label of a PQC file is the plain IETF
                                                construction (§9.1 corrected in 1.4); xchacha_nonce_format is NOT written
   aes-siv:                                     ct = AES-SIV(dk).encrypt(plaintext, [nonce, aad])  (aad omitted when none) — the
                                                12 bytes are the FIRST S2V component, never an IV (§9.1 corrected in 1.4)
   payload = encaps || nonce || ct                          (KEM ciphertext length fixed by the mechanism: 768 / 1088 / 1568)
7. file = metadata_b64 || ":" || standard_b64(payload)
```

`encryption` members: `algorithm, encryption_data, pqc_public_key,
pqc_private_key, pqc_key_salt, pqc_key_encrypted` (§14.2), all Base64
except the boolean. The data key is 32 bytes for every data cipher; the
ciphertext of the 12-byte-nonce AEADs and of aes-siv is 16 + len(plaintext)
bytes long.

**`encryption_data` policy (the Rust review gap, resolved):**

| `encryption_data` | 1.4.x writer | 1.5.x writer | Canonical writer |
|---|---|---|---|
| `aes-gcm` (default), `aes-gcm-siv`, `chacha20-poly1305`, `aes-siv`, `xchacha20-poly1305` | as above | as above | MAY (vectors wk21–wk23) |
| `threefish-512`, `threefish-1024` | **mislabelled**: the dispatch has no Threefish branch and silently falls back to AES-GCM while recording the Threefish name; 1.4.x reads its own files back the same way, 1.5.x cannot (**W-24**) | real construction: `tf_key = HKDF-SHA256(ikm = dk, salt = none, info = encryption_data ‖ b"-pqc-key-expansion", len = 64 / 128)`; `tf_nonce = 32 / 64 random bytes`; `payload = encaps ‖ tf_nonce ‖ Threefish-AEAD(tf_key, tf_nonce, plaintext, aad)`; the 12-byte nonce of step 6 is drawn and NOT stored; 1.4.x cannot read it (vector wk24) | **MUST NOT** emit (no form is readable by both lines; the 1.4.x form is a defect). §9.1 specifies the 1.5.x construction for readers. |
| `aes-ocb3`, `camellia`, `fernet`, any other string | mislabelled as above (silent AES-GCM) | refused ("Unsupported encryption_data cipher", gitlab#295) | MUST NOT |

Other ids: `kyber*-hybrid` (1.5.x refuses; read-only alias), `hqc-*-hybrid`
(both writers emit them at fv 14 and every reader of fv ≥ 7 rejects them at
the schema — **W-25**, gitlab#313), `mayo-*` / `cross-*` (gitlab#309,
Appendix A.9): a conforming writer MUST NOT emit any of them.

### 14.11 Recipient-mode encryption

The forward operation of §9.2 (`encrypt_file_asymmetric`), `format_version`
7, `mode: "asymmetric"`:

```
1. bulk_password = 32 random bytes (raw, used as the password bytes)
2. salt = 16 random bytes;  derivation_config = {salt, hash_config, kdf_config} — see the profile note below
3. K  = SEQUENTIAL derivation (§5.3) of bulk_password at format_version 7 (no accumulator, K = chain output), key_length 32
   dk = finalise as for "fernet" (§5.5): urlsafe_b64(K) with a KDF stage, standard_b64(SHA256(K)) without;  aes_key = dk[0:32] (the TEXT's first 32 bytes)
4. nonce = 12 random bytes;  payload = nonce || AES-256-GCM.encrypt(aes_key, nonce, plaintext, aad = none)
   encrypted_hash = SHA256(payload) hex                                                     (over the raw blob, before Base64)
5. for each recipient, in the order given (duplicates are NOT removed — a writer SHOULD reject a duplicate key_id):
       (encaps, ss) = ML-KEM-768-encapsulate(recipient KEM public key)          (the wrapper is fixed to ML-KEM-768 on both lines:
                                                                                 a recipient identity with another KEM cannot be addressed)
       wk = HKDF-SHA256(ikm = ss, salt = none, len = 32, info = b"openssl_encrypt.password_wrap.v3|" || b"ML-KEM-768" || b"|ct=" || SHA256(encaps))
       encrypted_password = nonce_r(12 random) || AES-256-GCM.encrypt(wk, nonce_r, bulk_password, aad = none)
       entry = {key_id: the recipient's identity fingerprint — the v2 construction of §9.2 over the recipient's KEM and signing
                public keys, NOT an arbitrary label [corrected in 1.4.3], kem_algorithm: "ML-KEM-768", encapsulated_key: b64(encaps),
                encrypted_password: b64(...), wrap_version: 3}
6. metadata_unsigned = {format_version: 7, mode: "asymmetric", derivation_config, asymmetric: {recipients: [entries], sender:
                        {key_id: the sender's identity fingerprint (§9.2 v2 construction), sig_algorithm: "ML-DSA-65"}}, hashes: {encrypted_hash},
                        encryption: {algorithm: "aes-gcm", encryption_data: "aes-gcm"}}
7. canon = JSON(metadata_unsigned, sort_keys, separators (",", ":"), ensure_ascii = false)
   signature = Dilithium3-sign(sender signing private key, canon)              (liboqs "Dilithium3" under the on-disk name "ML-DSA-65", §9.2:
                                                                                CRYSTALS-Dilithium round 3, public key 1952 bytes, signature 3293
                                                                                bytes — a 3309-byte FIPS 204 ML-DSA-65 signature MUST NOT be substituted)
   metadata = metadata_unsigned + {signature: {algorithm: "ML-DSA-65", value: b64(signature)}}   (appended last)
8. file = serialise(metadata) per §14.2 (default separators, insertion order) as Base64 || ":" || standard_b64(payload)
```

The signature therefore covers `hashes.encrypted_hash` and every recipient
entry, and is computed AFTER the payload; signing is mandatory (the writer
refuses a sender without a signing key). Implementers MUST select the
historical CRYSTALS-Dilithium round-3 primitive by generation and wire sizes
(public key 1952, signature 3293 for `Dilithium3`), not merely by a
library or module name such as `dilithium3`: the Rust clean-room run
(`FORMAT_1_4_2_RUST_WRITER_FOLLOWUP.md`) first picked a crate whose
`dilithium3` module produced the 3309-byte FIPS 204 form, which no reader of
this format accepts **[added in 1.4.2]**. `aead_binding` and `xor_mode` are
never written on recipient files; the payload AEAD has no AAD. Only wrap
version 3 is written by either line (versions 1 and 2 are read-only, §9.2).

**Identity fingerprints [corrected in 1.4.3].** A writer that addresses an
identity it did not create copies the identity's stored fingerprint
unchanged; a writer that creates identities computes the §9.2 v2 fingerprint
from the KEM and signing public keys and the two on-disk algorithm names. A
file whose `recipients[].key_id` is not the recipient's fingerprint is
unreadable by every production reader (recipient lookup fails before
decapsulation), and a `sender.key_id` that is not the sender's fingerprint
defeats the reader's automatic sender resolution. Placeholder values such as
`"aabbcc"` are never conforming.

> **Interoperability report held outside this repository (informative, not
> a normative rule).** After the 1.4.3 `key_id` correction the independent
> FORMAT-based Rust writer regenerated its asymmetric artifact using the
> normative recipient and sender fingerprints of §9.2. The clean-room
> environment reported that the regenerated file, tested unmodified (no
> metadata patching, no signature bypass), was accepted by both production
> readers (`--with-key <recipient identity> --verify-from <sender contact>`,
> without `--no-verify`): recipient resolved by fingerprint, Dilithium3
> (on-disk `ML-DSA-65`) signature verified before decapsulation, ML-KEM-768
> decapsulated, wrap version 3 unwrapped, derivation reproduced (SHA-512 ×5,
> BLAKE2b ×3), AES-GCM payload decrypted, expected plaintext recovered, exit
> status 0. This repository holds none of that run's evidence — no artifact
> hash or size, no command log, no reader commit or version string — so it
> cannot be re-verified from the repository and §14.18 does not count it
> (the row stays "no" until the evidence is committed; see
> `FORMAT_1_4_3_RECIPIENT_KEY_ID.md`, which records the in-repository
> Python-writer run only). History preserved: the original Rust artifact
> used placeholder ids because specs 1.4–1.4.2 permitted that reading; a
> test-only patched copy had already shown the ML-KEM / wrap-v3 / KDF /
> payload construction to be interoperable; 1.4.3 corrected the identifier
> rule. The superseded failure was an identity-addressing ambiguity of the
> specification, not a defect of the Rust cryptographic construction.

**Derivation profile [canonical choice].** The two lines write different
default derivation configs for the bulk password: 1.4.x
`hash_config {sha512: 5, blake2b: 3}`, `kdf_config {pbkdf2: {rounds: 100000},
kdf_flag_variant: "loud"}` (vector wk25, which 1.5.x cannot read because it
refuses sequential PBKDF2 files); 1.5.x the same hash stages and
`kdf_config: {}` (vector wk31, readable by both lines). Because the bulk
password is 32 random bytes, stretching adds nothing; the canonical writer
MUST emit the 1.5.x form (`kdf_config: {}` → `dk = standard_b64(SHA256(K))`,
the A-2 row of §5.5).

### 14.12 Hidden-container writing

The inverse of §3.4 (`hidden_header.wrap_hidden`, identical on both lines),
applied to a file that is otherwise built exactly as §14.5–§14.11:

```
inputs:  header_bytes = the metadata JSON text bytes of §14.2 (the SAME bytes whose Base64 is metadata_b64 and the bulk AAD —
                        no re-serialisation, no padding, no length rounding, header_len = len(header_bytes))
         body         = the raw payload blob (§14.5 / §14.6 blob WITHOUT the container Base64; §14.10 payload; §14.11 payload)
                        or, for streaming, the OESC stream (§14.7 body)
         salt         = the derivation salt (the SAME 16 bytes as derivation_config.salt — the writer reuses them; a writer MUST
                        use its derivation salt here, the reader derives the outer key from these bytes)
         second_password (keyed mode iff non-empty)
1. nonce = 24 random bytes
2. okey  = derive_outer_key(salt, second_password) exactly as §3.4 (keyless HKDF-SHA512 / keyed SHA3-512 × 100 000 → Argon2id × 5 → scrypt → HKDF);
   stream_key = okey[0:32];  len_key = okey[32:64]
3. whitened_len = uint32_be(header_len) XOR keystream(len_key, nonce, 4)                     (§3.4 XChaCha20 keystream)
4. keyless:  header_region = header_bytes XOR keystream(stream_key, nonce, header_len);  auth = 16 random decoy bytes
   keyed:    aad = salt || nonce || whitened_len
             header_region || auth = XChaCha20-Poly1305.encrypt(stream_key, nonce, header_bytes, aad)   (auth = the 16-byte tag)
5. file = salt || nonce || whitened_len || header_region || auth || body
   streaming: the reference calls the wrap with an EMPTY body and appends the OESC stream to the same output afterwards — the bytes are identical
```

There is no header-size randomisation and no upper bound enforced on write
(the reader's 64 MiB bound of §3.4 applies; a writer MUST NOT exceed it). A
hidden file is 60 bytes plus `header_len` plus the body; the reader's
container detection (§3.2) relies on the first 60 bytes not decoding as a
standard-container prefix, which random bytes satisfy. Every mode can be
hidden: single, cascade, streaming (vector wk28), envelope, PQC hybrid and
recipient files. Keyed mode is selected by a non-empty second password;
1.5.x's CLI produces the keyless hidden container BY DEFAULT for every new
file (`--legacy-format` opts out) while 1.4.x's CLI writes the standard
container unless `--hidden-header` or a second password is given — a
command-line default, not a format difference; the library default on both
lines is the standard container.

### 14.13 ASCII armor

`armor.armor(container_bytes)` — identical on both lines, applied to the
complete finished container (standard or hidden, streaming included):

```
-----BEGIN OPENSSL-ENCRYPT MESSAGE-----\n
<standard Base64 of the whole file, in lines of exactly 64 characters, the last line shorter (never empty)>\n
=<4 Base64 characters of the 3-byte big-endian CRC-24 of the raw bytes, OpenPGP parameters (§3.1)>\n
-----END OPENSSL-ENCRYPT MESSAGE-----\n
```

Line ending `\n`; the CRC line is ALWAYS emitted; no header lines are ever
emitted (reader-only tolerance, §3.1); the label is `MESSAGE`; the output
ends with exactly one `\n` after the END line. Armoring a hidden container is
allowed and removes its indistinguishability (§3.1). Vector wk29 is the
armor of the wk01 bytes.

### 14.14 Hash fields

| Field | Current writer rule |
|---|---|
| `aead_binding` | written as `true` on every file whose bulk cipher is an AEAD or a cascade (single, streaming, envelope, PQC hybrid); ABSENT on Fernet and recipient-mode files; NEVER written as `false` by any current writer. A writer MUST NOT write `false`; it MUST bind (the unbound form exists only in pre-binding files). |
| `hashes.encrypted_hash` | written ONLY when `aead_binding` is absent, i.e. Fernet (§14.5) and recipient mode (§14.11): SHA-256 hex of the raw payload blob before Base64 (the Fernet token bytes; `nonce ‖ ct ‖ tag` for recipient mode). MUST be absent on bound files (§6 consistency rule). |
| `hashes.original_hash` | NEVER written by either line (removed as a plaintext-confirmation oracle, gitlab#245). A writer MUST NOT write it. (Releases 1.4.0–1.4.8 wrote and signed it on recipient-mode files; readers still compare it when present, §10.) |
| `hashes` on bound files | the empty object `{}` — always present. |

### 14.15 Allowed and prohibited combinations

Legend: **MUST** = the canonical writer emits this form; **MAY** = permitted,
reader-valid on both lines; **line** = writable, but only one line reads it;
**RO** = historical / read-only (a reader accepts it, a current writer MUST
NOT create it); **NO** = a writer MUST NOT emit it (refused by the reference
writer, or unreadable); **BROKEN** = the reference writer emits it and the
reference reader rejects it (production defect, tracked).

| Feature | AES-GCM | AES-GCM-SIV | AES-SIV | ChaCha20 | XChaCha (fmt 2) | Threefish-512/1024 | Fernet | AES-OCB3 | Camellia | Cascade |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| ordinary one-shot, v14 | MUST | MAY | MAY | MAY | MAY | MAY | MAY (non-AEAD) | NO (RO) | NO (RO) | MAY |
| streaming | MAY | MAY | MAY | MAY | MAY | MAY | NO | NO (RO, 1.4.x files exist) | NO | line (§14.7) |
| envelope (DEK/KEK) | MAY | MAY | MAY (32-byte DEK) | MAY | MAY | NO (refused) | NO (refused) | NO | NO | MAY |
| PQC hybrid data cipher | MAY | MAY | MAY (S2V) | MAY | MAY (12-byte, plain) | NO (1.4.x BROKEN / 1.5.x line) | NO (1.4.x BROKEN, 1.5.x refused) | NO (same) | NO (same) | n/a |
| hidden container | MAY | MAY | MAY | MAY | MAY | MAY | MAY | NO | NO | MAY |
| cascade layer | MAY | MAY | MAY (no layer nonce) | MAY | MAY | MAY | NO | NO (RO on 1.4.x) | NO | — |
| recipient mode | MUST (only) | NO | NO | NO | NO | NO | NO | NO | NO | NO |
| XChaCha nonce format 1 (1-S, 1-C, 1-T) | — | — | — | — | RO | — | — | — | — | RO |

KDF / version restrictions (§14.1, §14.4): `format_version` 14 MUST; 13
(independent or sequential), 11, 9, 7 compatibility only; 12 streaming only
(non-streaming 12 BROKEN, W-4); 8, 10, < 7, > 14 NO. `pbkdf2` NO;
`whirlpool` NO; unapplied stages NO; HKDF-only NO; empty derivation NO
(canonical); Balloon without `space_cost` NO; `argon2`/`randomx` rounds 0
NO (scrypt / Balloon rounds are inert). Cascade `hkdf_hash` MUST be one of
`sha256`, `sha384`, `sha512`, `sha3-256`, `blake2b` (`sha3-384`, `sha3-512`,
`blake2s` BROKEN, W-15). Chain length ≥ 2; duplicate members MAY (SHOULD
NOT). Streaming `chunk_size` 1024 … 67 108 864 (else BROKEN, W-19).
PQC ids: `ml-kem-*-hybrid` / `ml-kem-*-chacha20` MAY; `kyber*` NO (RO);
`hqc-*` BROKEN (W-25); `mayo-*` / `cross-*` BROKEN at fv 14 (gitlab#309),
RO at fv 5–6. Recovery slots: `passphrase`, `recovery_code`, `pqc` MAY
(both lines); `shamir` line (1.5.x creates and unlocks; 1.4.x opens the file
through the password only). Hash fields: §14.14.

**Production defects recorded by this specification** (all tracked; a
conforming writer treats each as NO):

| ID | Combination | What production does |
|---|---|---|
| W-4 | explicit `format_version` 12, non-streaming | both writers emit; every reader rejects (schema requires `streaming`) |
| W-15 | cascade `hkdf_hash` ∈ {sha3-384, sha3-512, blake2s} | both writers emit; every reader rejects (schema enum) |
| W-16 | library cascade flag with a single-cipher algorithm | 1.4.x/1.5.x library derives a single-cipher key for a cascade file; unreadable |
| W-19 | streaming `chunk_size` < 1024 | both writers emit; every reader rejects (schema minimum) |
| W-24 | PQC hybrid + `threefish-*` / `fernet` / `aes-ocb3` / `camellia` on 1.4.x | AES-GCM bytes under the wrong label; 1.5.x cannot read the file |
| W-25 | `hqc-*-hybrid` at fv ≥ 7 | both writers emit; every reader rejects (schema enum; gitlab#313) |
| gitlab#309 | `mayo-*` / `cross-*` at fv 14 | both writers emit; readers reject (Appendix A.9) |
| gitlab#311 | fv 9 + `aes-siv` + scrypt/Balloon | 1.4.x writes an AES-128-SIV file |

### 14.16 Validation and refusal rules

A conforming writer MUST NOT knowingly produce a file that a conforming
reader (§1–§13) cannot parse and decrypt. Before emitting any byte it MUST
reject:

1. a `format_version` other than 14 (canonical) — or, for a compatibility
   writer, anything outside {14, 13, 12 (streaming only), 11, 9, 7};
   `xor_mode: "sequential"` with `format_version` 14; streaming with the
   sequential derivation;
2. an unknown or removed `algorithm` (`camellia`, `aes-ocb3`, `kyber*`,
   `hqc-*`, `mayo-*`, `cross-*`) and an unknown cascade member;
3. a derivation configuration that violates §14.4 (unapplied stages,
   `pbkdf2`, `whirlpool`, `argon2`/`randomx` rounds < 1, `scrypt`/`balloon`/
   `hkdf` rounds > 1 or negative on the independent path (gitlab#337,
   gitlab#390), an enabled sequential-path stage with rounds < 1
   (gitlab#391), an `hkdf`
   `algorithm` other than `sha256` on the independent path (gitlab#387),
   HKDF only, empty,
   Balloon without `space_cost`, scrypt parameters the primitive rejects — n
   a power of two ≥ 2, r ≥ 1, p ≥ 1, memory within the platform limit);
4. a sequential no-KDF configuration with `xchacha20-poly1305`,
   `aes-gcm-siv` or `aes-ocb3` (§5.5 A-2, unreachable);
5. a cascade with fewer than two members, a non-AEAD member, or an
   `hkdf_hash` outside the five schema values; a cascade file whose key is
   not the raw 32-byte `K`;
6. a streaming `chunk_size` outside 1024 … 67 108 864; streaming with
   Fernet or a PQC hybrid; a cascade-over-streaming file without a target
   reader line;
7. an envelope with `fernet` or Threefish as the bulk cipher; a `dek_slots`
   list without `dek_slots_mac` when non-empty; a passphrase slot whose
   Argon2 parameters lie outside the reader bounds of §8.2;
8. a PQC hybrid whose `encryption_data` is outside {aes-gcm, aes-gcm-siv,
   chacha20-poly1305, xchacha20-poly1305, aes-siv}; a PQC file without a
   wrapped private key when the file is meant to be password-decryptable
   (the reference always wraps); a KEM or signature mechanism the local
   library does not provide;
9. a recipient set with an unknown or non-ML-KEM-768 recipient key, or
   without a sender signing key;
10. a hidden header longer than 64 MiB; an armor body that is not the
    complete container;
11. any metadata object that fails the JSON schema of the version written
    (§14.2 "Schema validation").

**Failure atomicity** is an operational property, not part of the on-disk
contract, and is deliberately out of scope here: the reference writes the
output directly (no temporary file, no fsync, no removal of partial output on
failure; permissions are tightened to owner-only after the write) except for
an in-place rewrite of the input, which is staged and renamed. A
recommendation is recorded in `WRITER_SPEC_RESOLUTION.md` (W-30) for a future
operational specification.

### 14.17 Deterministic writer vectors (test harness)

A production writer draws its random values (§14.3), so exact-byte tests of
an independent encryptor require **injected** values. The methodology is
test-only: nothing in it changes the format, and a production writer MUST
NOT derive its random values from any seed.

**Derivation of the deterministic vectors [note added 2026-12-16,
gitlab#337].** Every deterministic vector derives with `sha256 × 2` and
`scrypt(64, 1, 1)` recorded as `rounds: 10` — written before §14.4 forbade
`rounds` > 1 for scrypt on the independent path. The vectors stay frozen
(their bytes are the contract and a reader ignores the member), so an
independent writer reproducing them emits `rounds: 10` FOR THE VECTORS ONLY
and MUST emit `rounds: 1` in production; the reference writer reproduces
them through its test-only `encrypt_file(_test_only_allow_unapplied_kdf_params=True)`
override (`scripts/format_spec_writer_kat.py`, `test_format_writer_kats.py`).

**Count [clarified in 1.4.2].** The writer KAT corpus contains **25
deterministic vectors**: twenty-four (wk01–wk20, wk26–wk29) exercise the
canonical writer profile of §14.1, and wk30 exercises the optional
`format_version` 13 sequential compatibility-writer profile. The six
remaining files (wk21–wk25, wk31) are frozen production ciphertexts, not
deterministic vectors. Clean-room results are evidence, not requirements: the
earlier Python canonical-profile rehearsal evaluated the 24 canonical-profile
vectors and matched 23 / 24 before the 1.4.1 wk10 correction
(`FORMAT_1_4_WRITER_FOLLOWUP.md`); the independent Rust writer additionally
implemented the optional wk30 compatibility profile and reproduced all 25
deterministic vectors byte for byte on its frozen pre-exposure implementation
(`FORMAT_1_4_2_RUST_WRITER_FOLLOWUP.md`).

**Method.** `scripts/format_spec_writer_kat.py` runs the production writer
of one line with every random source replaced by a labelled deterministic
stream, the wall clock frozen at `2026-09-19T12:00:00Z` (`encrypted_at`;
the Fernet timestamp `1789819200`), and records every injected value by
name in `testfiles/format_spec/writer_kat/manifest.json` (`random_values`,
in the order the reference draws them — the order is informative; an
independent writer injects the named values wherever its own code draws
them). Password `spec-vector-password`; second password
`spec-second-password`; passphrase `golden fixture recovery passphrase`;
derivation, unless a vector states otherwise, exactly this `derivation_config`
content **[clarified in 1.4.1]**:

```
hash_config = {"sha256": {"rounds": 2}}
kdf_config  = {"scrypt": {"enabled": true, "n": 64, "r": 1, "p": 1, "rounds": 10}}
```

(`rounds: 10` is part of the metadata bytes and therefore of every
byte-exact vector, although the independent-path scrypt derivation ignores
it — §5.2, one scrypt call; the canonical writer policy of §14.2, which
recommends `rounds: 1`, is not changed by the vectors' value);
plaintexts as §13 (`plain.txt` 45 bytes, `plain_2chunks.txt` 2160 bytes,
`plain_multiblock.txt` 300 bytes). Vectors marked **deterministic** are
reproduced byte for byte by the production writer of the line named (both
lines for "both"), checked by `unittests/test_format_writer_kats.py` on
every run; vectors marked **frozen** contain liboqs randomness (key pair,
encapsulation, signature) that cannot be injected — for them the manifest
publishes every deterministic pre-PQC input and the committed file is the
production ciphertext (evidence limitation stated per vector). The reference
of the reading line and the clean-room decryptor decrypt every vector.

| Vector | §14 | Written by | Deterministic | What it pins |
|---|:--:|:--:|:--:|---|
| `wk01_v14_aesgcm` | 14.5 | both | yes | canonical v14 single cipher; the exact §14.2 JSON bytes |
| `wk02_v14_aessiv` | 14.5 | both | yes | 64-byte key, 16 random filler bytes (ignored by the reader) |
| `wk03_v14_xchacha2` | 14.5 | both | yes | nonce format 2, 24 stored bytes, `xchacha_nonce_format: 2` |
| `wk04_v14_threefish512_multiblock`, `wk05_v14_threefish1024_multiblock` | 14.5 | both | yes | five / three CTR blocks, corrected counter placement |
| `wk06_v14_chacha`, `wk07_v14_aesgcmsiv` | 14.5 | both | yes | 12-byte nonces |
| `wk08_v14_fernet` | 14.5 | both | yes | non-AEAD: `encrypted_hash`, no `aead_binding`, frozen token timestamp and IV |
| `wk09_v14_cascade` | 14.6 | both | yes | derived layer nonces, all-layer AAD, `layer_info` / `total_overhead` |
| `wk10_v14_cascade_alias_siv_xchacha` | 14.6 | both | yes | literal alias strings, AES-SIV layer without prefix, XChaCha layer |
| `wk11_v14_stream_aesgcm`, `wk12_v14_stream_aessiv` | 14.7 | both | yes | three chunks (1024, 1024, 112), trailer HMAC, AES-SIV `[aad_i]` |
| `wk13_v14_stream_cascade_14x` | 14.7 | 1.4.x | yes | 1.4.x per-chunk salt rule; readable by 1.4.x only |
| `wk14_v14_stream_cascade_15x` | 14.7 | 1.5.x | yes | `cascade_nonce_scheme: 2`; readable by 1.5.x only |
| `wk15_v14_envelope_noslots` | 14.8 | both | yes | `dek_slot_count: 0`, no MAC, canonical reduced AAD |
| `wk16_v14_envelope_cascade` | 14.8 | both | yes | cascade DEK wrap (random `cascade_wrap_salt`, format 12; regenerated for spec 1.5.0) |
| `wk17_v14_envelope_stream` | 14.8 | both | yes | streaming `aad_prefix = envelope_aad` |
| `wk18_v14_envelope_passphrase_slot` | 14.9 | both | yes | passphrase slot with the writer's Argon2 defaults, slot MAC |
| `wk19_v14_envelope_code_slot` | 14.9 | both | yes | recovery-code slot; the manifest carries the Base32 text form |
| `wk20_v14_envelope_shamir_slot` (+ `_share1..3.json`) | 14.9 | 1.5.x | yes | 2-of-3 Shamir slot, share files, injected coefficients |
| `wk21_v14_pqc_aesgcm`, `wk22_v14_pqc_aessiv`, `wk23_v14_pqc_xchacha` | 14.10 | 1.4.x | frozen | v14 transcript binding; aes-siv `S2V([nonce, aad])`; xchacha = plain 12-byte ChaCha20-Poly1305 |
| `wk24_v14_pqc_threefish512_15x` | 14.10 | 1.5.x | frozen | the 1.5.x Threefish data cipher (second HKDF, 32-byte nonce); readable by 1.5.x only |
| `wk25_v7_recipient_14x` | 14.11 | 1.4.x | frozen | 1.4.x derivation profile (pbkdf2 loud); readable by 1.4.x only |
| `wk31_v7_recipient_15x` | 14.11 | 1.5.x | frozen | canonical derivation profile (no KDF); readable by both |
| `wk26_v14_hidden_keyless`, `wk27_v14_hidden_keyed` | 14.12 | both | yes | keyless (decoy auth) / keyed (tag) around wk01's bytes |
| `wk28_v14_hidden_stream` | 14.12 | both | yes | hidden container around an OESC stream |
| `wk29_v14_armor` | 14.13 | both | yes | armor of the wk01 bytes |
| `wk30_v13_sequential` | 14.1 | both | yes | compatibility writer: format_version 13, `xor_mode: "sequential"` |

Every "both" vector is byte-identical on the two lines (verified by
generating on each and comparing); the manifest stores the SHA-256 of every
file. An independent writer test therefore reads: inject the manifest's
values, write, compare bytes (deterministic vectors) — and, for every
vector, decrypt the independent writer's output with the reference of the
target line and with the clean-room decryptor.

### 14.18 Writer coverage matrix

Companion of §13.0 for the writer side. Levels: **reader specified** (§1–§13);
**writer specified** (§14); **production writer observed** (the reference
writes it today; the line if only one); **deterministic writer vector** (a
byte-exact §14.17 vector exists); **independent writer exercised** (an
implementation written from this specification, using §14 as the normative
writer contract together with the sections it cross-references, produced
the form); **production reader accepted independent output**. The last two
columns are filled by the encryption-side conformance run (an independent
writer → the 1.4.x and 1.5.x readers → the Go and Rust readers); a row is
marked "no" until such a run has exercised it — the existence of the
independent *decryptors* does not count, and neither does a run whose
evidence is not committed to this repository. No row has yet been through
that run with evidence held here: the Rust writer's recipient-mode
regeneration run is reported from the clean-room environment only (§14.11),
so its row stays "no" until its artifact hash, command log and reader
identification are committed.

| Path | Reader spec | Writer spec | Prod. writer observed | Det. vector | Indep. writer | Prod. reader accepted indep. output |
|---|:-:|:-:|:-:|:-:|:-:|:-:|
| v14 single cipher: aes-gcm, aes-gcm-siv, aes-siv, chacha20, xchacha fmt 2, fernet | yes | yes | both | wk01–03, 06–08 | no | no |
| Threefish-512 / -1024 multi-block | yes | yes | both | wk04, wk05 | no | no |
| §14.2 metadata bytes (insertion order, separators, sparse config) | yes | yes | both | every deterministic vector | no | no |
| cascade (canonical and alias names, AES-SIV layer, XChaCha layer) | yes | yes | both | wk09, wk10 | no | no |
| streaming single cipher; streaming AES-SIV | yes | yes | both | wk11, wk12 | no | no |
| cascade over streaming, 1.4.x rule / 1.5.x scheme 2 | yes | yes | 1.4.x / 1.5.x | wk13 / wk14 | no | no |
| envelope: no slots; cascade wrap; streaming | yes | yes | both | wk15–wk17 | no | no |
| recovery slots: passphrase, recovery_code, pqc, shamir | yes | yes | both / both / both / 1.5.x | wk18, wk19, (pqc: §13.44 reader vector), wk20 | no | no |
| PQC hybrid: aes-gcm, aes-siv, xchacha data ciphers | yes | yes | both | wk21–wk23 (frozen) | no | no |
| PQC hybrid: Threefish data cipher | yes (1.5.x form) | MUST NOT | 1.5.x (1.4.x mislabels) | wk24 (frozen) | no | no |
| recipient mode | yes | yes | both (different profiles) | wk25, wk31 (frozen) | no (Rust-writer run reported outside this repository, §14.11) | no (same report; not re-verifiable here) |
| hidden keyless / keyed / streaming | yes | yes | both | wk26–wk28 | no | no |
| ASCII armor | yes | yes | both | wk29 | no | no |
| compatibility writer: v13 sequential | yes | yes | both | wk30 | no | no |
| compatibility writer: v11, v9, v7 | yes | yes (MAY) | both | none | no | no |
| pepper mixing | yes | out of scope | both (device) | none | no | no |
| broken combinations (§14.15) | reader rejects | MUST NOT | emitted | pinned by `expectedFailure` tests | n/a | n/a |

### 14.19 Writer-side security requirements (informative)

These are implementation requirements, kept apart from the byte-format
rules above:

- every nonce, salt, DEK, recovery secret and decoy byte MUST come from a
  CSPRNG (§14.3); a nonce MUST NOT be reused under the same key by any
  primitive above (a per-file key with a fresh random salt makes the file's
  nonces single-use; envelope re-wraps draw a fresh wrap nonce);
- the metadata object MUST be final before the AAD is taken from it, and the
  AAD bytes MUST be frozen before the bulk encryption starts (§14.2, §14.8
  step 7); a writer MUST NOT patch the metadata after encryption;
- a failed or aborted encryption MUST NOT be resumed with the same nonces or
  DEK; start over with fresh values;
- the password, the derived key, the DEK, slot KEKs, the recovery code, the
  Shamir secret and PQC private keys MUST never be serialised into the file
  except in the wrapped forms this document defines (`pqc_private_key`,
  `wrapped_dek`, slot `wrap`); the reference wipes them from memory after
  use, and an implementation SHOULD do the same where its language permits;
- `encrypted_at` is a wall-clock leak by design; a writer MAY round it
  further, but MUST keep the format;
- the plaintext-release rule of §1 is reader-side; the writer's counterpart
  is never to emit `original_hash` (§14.14).

---

## Appendix A. Legacy format versions 3–11

Everything here is read-only compatibility. A prototype MAY skip it.

### A.1 Metadata shapes

- **v3 (flat):** top-level `salt`, `algorithm`, `hash_config` as `{name: rounds_int}`,
  `original_hash`, `encrypted_hash`, `pbkdf2_iterations` (int), flat
  `scrypt` / `argon2` / `balloon` objects, `pqc_*` fields at top level. Read it
  by mapping into the v4 shape: `derivation_config = {salt, hash_config:
  {name: {rounds}}, kdf_config: {pbkdf2: {rounds: hash_config.pbkdf2_iterations},
  scrypt, argon2, balloon}}`, `hashes = {original_hash, encrypted_hash}`,
  `encryption = {algorithm, pqc_*}`. **The PBKDF2 count of a v2/v3 file is the
  `pbkdf2_iterations` member nested INSIDE the flat `hash_config`** (10 000 in
  the tool's fixtures); the top-level `pbkdf2_iterations` (100 000 there) is
  NOT read for v2/v3 **[corrected in 1.3, HF-11]**. The flat `hash_config`
  also carries a `type` member (argon2 type as text) that is ignored.
  `aead_binding` is always false for v1–v3. §13.61, §13.62.
- **v4:** the nested shape of §4 without `encryption_data`. **v5:** adds
  `encryption.encryption_data`. **v6:** adds `encryption.hsm_plugin`,
  `hsm_config.slot`, `pepper_plugin`, `pepper_name`, `derivation_config.keystore_id`
  (`hsm_config.pepper_derivation` / `hsm_config.device_serial` / `hsm_config.device_tag` are 1.5.0 / 1.4.10 additions at any version ≥ 6, §5.6).
- **v7:** asymmetric recipient shape (§9.2). **v8:** cascade fields (§4.1).
  **v9–v11:** as v8; `xor_mode` first appears at v6-shaped writers as
  `"sequential"` for 8/10 and `"independent"` for ≥ 11, absent for 9.
- `xchacha_nonce_format` absent ⇒ 1 on every legacy file.
- `algorithm` absent (format_version 1) ⇒ `fernet`.

### A.2 Derivation routing by version

| Version | Path | Notes |
|:-------:|------|-------|
| 3–6 | sequential, no XOR | predictable round salts (A.3); BLAKE3 legacy buffer (A.5) |
| 7, 9 | sequential, no XOR | chained round salts |
| 8, 10 | sequential **with** XOR accumulator | last stage cancels (A.4) |
| 11, 12 | independent-XOR, shared component salt | duplicate identical stages would cancel |
| 13 | by `xor_mode` | §5 |

"No XOR" means: the chain of §5.3 steps 2–3 runs and `K` is simply the final
chained value `p` (no accumulator). The finalisation rules of §5.5
(sequential) apply.

### A.3 Round salts and keyed-hash keys below version 7

For argon2, balloon, scrypt and hkdf rounds `i ≥ 1`:
`s_i = SHA256(salt || ascii(i))[0:16]` instead of `p[0:16]`; round 0 is
unchanged (`s_0 = salt`). **pbkdf2 differs [corrected in 1.3]:** EVERY round
including round 0 uses the FULL 32-byte digest, `s_i = SHA256(salt ||
ascii(i))` (no truncation); §13.61 and §13.65.

**Keyed hash stages below v7 [corrected in 1.3.1 — shake256 was omitted].**
For blake2b, blake3 AND shake256 the per-round value is derived from the salt
on EVERY round:

```
v <  7:  r_i = SHA256(salt || ascii(i))            for every round i, including i >= 1
v >= 7:  r_0 = SHA256(salt || ascii(0));  r_i = buf[0:32] for i >= 1      (§5.3 step 2)
blake2b: key  = r_i[0:32];   blake3: key = r_i[0:32];   shake256: the appended suffix m = r_i
```

The modern `buf[0:32]` rule begins at v7. Pinned by the v5 corpus files
`format_spec/corpus/v5/test1_fp100_fernet_shake256_argon2.txt` (shake256 × 2)
and `…/test1_fp110_xchacha_blake2b_sha256_argon2_scrypt.txt` (blake2b × 2),
and by §13.59 / §13.60 (shake256 × 100 and blake2b × 100 at v5). RandomX
always uses the chained rule of §5.3.

### A.4 The sequential-XOR cancellation (versions 8 and 10)

After the KDF stages, `acc.append(N(p))` is executed once more before the XOR
(§5.3 step 4). That value equals the snapshot the last stage already appended,
so the two cancel and the last stage does not contribute to `K`. A decryptor
MUST reproduce this (it is the on-disk key), even though it means an
Argon2-only v8/v10 file's key is `N(SHA256(password || salt))` XOR the hash
stage snapshots. Version 13 removed the extra append.

### A.5 BLAKE3 buffer below version 7

For `format_version ≤ 6` the buffer of §5.3 step 2 is **not** padded to 64
bytes: `buf = password || salt || pepper` exactly, and each 64-byte BLAKE3
digest is truncated to `len(buf)` when copied back (releases before 1.3.5
behaved this way; 1.3.5–1.4.9 could not read such files).

### A.6 PBKDF2 quirks

- The stage runs `rounds` separate PBKDF2-HMAC-SHA256 calls with
  `iterations = 1` and `dklen = key_length`, chaining the output (§5.3), not a
  single call with `rounds` iterations.
- A v4 file whose nested `kdf_config.pbkdf2` was recorded as a boolean
  (enabled flag) instead of `{rounds: n}` was encrypted with exactly **one**
  round; the reference reproduces that single round on decrypt.
- Activation is by `pbkdf2_rounds > 0` (§5.1), never by an `enabled` member;
  the boolean form above is the only case where the count is not stored.
- Files that record `pbkdf2` rounds but derive on the independent path never
  used them (ignore).
- 1.5.x refuses sequential-path files with pbkdf2 rounds > 0.

### A.7 Whirlpool [1.4.x only]

`whirlpool` rounds hash the buffer with Whirlpool (64-byte output). If the
Whirlpool module was missing at encryption time, releases up to 1.4.9
silently substituted SHA-512 for the stage, on writing and on reading alike.
The 1.4.x reference never does so for a key that is written (it refuses),
and does so on decryption, with a warning, when the module is missing or
fails - a file written with the substitute decrypts only that way. (The
environment variable `OPENSSL_ENCRYPT_ALLOW_WHIRLPOOL_SHA512_FALLBACK`, which
gated this between gitlab#294 and 2026-12-20, has no effect any more.) The
substitution exists only on the sequential chain (§5.3). On the independent path Whirlpool is applied
unkeyed like the other stages and there is no substitution: a missing module
is an error. 1.5.x cannot read Whirlpool files.

### A.8 Bulk-layer legacy

- XChaCha `xchacha_nonce_format` 1: the three context rules of §7.1.1
  (one-shot: first 12 stored bytes; cascade layer: HKDF funnel; streaming:
  derived 12 bytes), pinned by §13.47. Cascade below v12: one shared salt for
  all layers and AAD only on layer 0 (§7.2). AES-OCB3 and Camellia: §7.1.
  Fernet files rely on `hashes.encrypted_hash`.
- Files written before 1.3.0 have no `aead_binding` field and were encrypted
  with no AAD; the field's absence is the only signal, no trial decryption is
  needed.

### A.9 PQC legacy

Kyber ids map to ML-KEM of the same size. KEM key derivation below v12 is
`SHA256(ss)`; v12/v13 files may need the bare-SHA256 retry (§9.1 step 6).
The payload layout of a real hybrid file is the §9.1 layout at every version
(HF-9 observed simulation payloads, below, not a different layout).
Recipient-mode signatures of every version are CRYSTALS-Dilithium round 3
under the `ML-DSA-*` names (§9.2).

**Signature-key hybrids (fv 5–6 only; HF-8).** `mayo-*-hybrid` and
`cross-*-hybrid` name NIST additional-signature schemes, not KEMs. The writer
of that era generated a signature keypair, wrapped the private key exactly as
§9.1 step 2 (`kk = SHA3-256(key)`, `pqc_key_encrypted: true`), stored the
public key, and encrypted the payload with **AES-256-GCM under a key derived
from the private key** — no encapsulation happens:

```
dk      = HKDF-SHA256(ikm = private_key_bytes, salt = base64_decode(encryption.pqc_sig_hkdf_salt) if present
                      else the 35 ASCII bytes b"OpenSSL-Encrypt-PQ-Signature-Hybrid",
                      info = b"encryption-key-" || the on-disk algorithm string (e.g. b"encryption-key-mayo-1-hybrid"), len = 32)
payload = nonce(12) || AES-256-GCM(dk)(plaintext, aad per §6)
```

Readable only at fv 5–6 (the schemas of fv ≥ 7 reject the ids); the 1.4.x
writer's ability to emit them at fv 14 is a bug, not a format. §13.59, §13.60.

**Simulation payloads (test artefacts, INTENTIONALLY UNSUPPORTED).** The
tool's own v3–v5 Kyber fixtures were produced without a KEM: the KEM
ciphertext slot begins with the 8 ASCII bytes `TESTDATA`, followed by a
4-byte big-endian length and the plaintext itself (or `FF FF FF FF` and a
`TESTNONCE123`-delimited tail). Such a payload carries no encryption at all
and MUST be rejected; the reference decrypts it only with an explicit opt-in.

---

## Appendix B. Balloon hashing as implemented

The tool ships its own Balloon implementation (Boneh–Corrigan-Gibbs–Schechter,
"Balloon hashing", single-buffer variant with SHA-256). A decryptor MUST
reproduce it exactly. `Hb(args…)` hashes the concatenation of its arguments
encoded as: integer → `uint64_le`; text → UTF-8; bytes → as is.

```
Hb(a1, a2, …) = SHA256( enc(a1) || enc(a2) || … )

Balloon(password, salt, space_cost, time_cost, delta):
    # password is TEXT (UTF-8), salt is BYTES
    buf[0] = Hb(0, password, salt);  cnt = 1
    for s in 1 .. space_cost-1:                       # expand
        buf[s] = Hb(cnt, buf[s-1]);  cnt += 1
    for t in 0 .. time_cost-1:                        # mix
        for s in 0 .. space_cost-1:
            buf[s] = Hb(cnt, buf[(s-1) mod space_cost], buf[s]);  cnt += 1
            for i in 0 .. delta-1:
                idx_block = Hb(t, s, i)
                other     = uint32_le( Hb(cnt, salt, idx_block)[0:4] ) mod space_cost;  cnt += 1
                buf[s]    = Hb(cnt, buf[s], buf[other]);  cnt += 1
    return buf[space_cost-1]                           # 32 bytes

BalloonM(password, salt_text, space_cost, time_cost, parallel_cost, delta):
    # password is BYTES here, salt_text is TEXT
    for p in 0 .. parallel_cost-1:
        out_p = Balloon(password, UTF8(salt_text) || uint64_le(p+1), space_cost, time_cost, delta)
    out = out_0 XOR out_1 XOR …                         # order-independent
    return Hb(password, salt_text, out)                # 32 bytes
```

Note that inside `Balloon`, `Hb(0, password, salt)` encodes the password as
UTF-8 when it is text and raw when it is bytes; `BalloonM` passes bytes. The
independent-XOR path calls `Balloon` with the **hex text** of the 32-byte seed
(§5.2); the sequential path calls `BalloonM` with the chained bytes and
`salt_text = repr(round_salt)` (§5.3). Parameter bounds enforced by the
reference: `space_cost ≤ 1 000 000`, `time_cost ≤ 100 000`, `delta ≤ 100`,
`parallel_cost ≤ 256`.

---

## Appendix C. Where this lives in the reference implementation (maintainers)

Paths under `openssl_encrypt/modules/` on `feature/v1.4.x-development`. Line
numbers drift; anchor on the symbol.

| Section | Symbol(s) |
|---------|-----------|
| §3.1 armor | `armor.py`: `armor`, `dearmor`, `is_armored_file`, `_crc24` |
| §3.2–3.4 containers | `hidden_header.py`: `looks_like_legacy`, `is_hidden_format`, `read_hidden_header`, `derive_outer_key`, `_subkeys`, `_xchacha_keystream`; `crypt_core.py`: `_maybe_peel_hidden`, `_read_metadata_only` |
| §4 metadata | `crypt_core.py`: `create_metadata_v8`, `decrypt_file` (metadata extraction), `json_validator.py`: `validate_metadata`, `schemas/metadata_v{3..14}_schema.json` |
| §5.1 routing | `crypt_core.py`: `decrypt_file` (`xor_mode` predicate), `APPLIED_HASH_STAGES` / `UNAPPLIED_HASH_STAGES` |
| §5.2 independent | `crypt_core.py`: `generate_key_independent_xor`, `_v14_seed_encode`, `_indep_xor_component_salt`, `compute_hash_independent`, `compute_kdf_independent`, `normalize_to_key_length_secure` |
| §5.3 sequential | `crypt_core.py`: `generate_key`, `multi_hash_password` (buffer sizing: `uses_blake3`, `buffer_size`), `xor_bytes_secure`; `secure_memory.py`: `secure_memcpy` (copies `min(len)` bytes — the truncation rule of step 2) |
| §5.3 dropped stages | `crypt_core.py`: `_kdf_stage_failure` (deterministic ValueError/TypeError with `_is_from_decryption_metadata`) |
| A.1 / A.3 | `crypt_core.py`: `decrypt_file` v1–v3 branch (flat `hash_config` passed through; top-level `pbkdf2_iterations` unused for v2/v3), PBKDF2 loop (`iteration_specific_salt` full digest below v7) |
| A.9 signature-key hybrids | `crypt_core.py`: `_derive_pqc_sig_key`, `decrypt_file` `is_signature_algorithm` branch; `pqc_adapter.HYBRID_ALGORITHM_MAP`; `pqc.py` `TESTDATA` opt-in |
| §5.5 finalisation | `crypt_core.py`: `generate_key` tail (`KeyStretch.key_stretch` / `hash_stretch` branches), `generate_key_independent_xor` step 5; `XChaCha20Poly1305.__init__` (32-byte check that makes the A-2 rows unreachable) |
| §5.6 peppers | `crypt_core.py`: `_combine_peppers`, `_resolve_hsm_slot`, `_unwrap_remote_pepper`; `plugins/hsm/*` |
| §5.7 / App. B | `randomx.py`: `randomx_kdf`, `_generate_seed_hash`; `balloon.py`: `_balloon`, `balloon_m`, `hash_func` |
| §6 AAD | `crypt_core.py`: `decrypt_file` (`aad_for_decrypt`), `is_aead_algorithm`; `envelope.py`: `envelope_aad` |
| §7.1.3 Threefish | `threefish_native/src/threefish_aead.rs`: `ctr_encrypt` (counter block = nonce tail ‖ u64le(i) ‖ zeros), `derive_poly_key` |
| §7.1 ciphers | `crypt_core.py`: `decrypt_file` dispatch, `get_nonce_size` (`(24, 12)` for XChaCha format 1), `XChaCha20Poly1305._process_nonce` (reached only with 12 bytes on this path), `CamelliaCipher`; `xchacha.py` (format 2); `registry/cipher_registry.py` (`XChaCha20Poly1305._process_nonce`: the cascade-layer HKDF funnel; alias table); `threefish_native/src/threefish_aead.rs` |
| §7.2 cascade | `cascade.py`: `CascadeKeyDerivation.derive_layer_keys`, `CascadeEncryption.decrypt` |
| §7.3 streaming | `streaming.py`: `StreamingDecryptor.decrypt_file`, `derive_chunk_nonce`, `build_chunk_aad`, `_derive_hmac_key`; 1.5.x: `derive_chunk_cascade_salt` |
| §8 envelope | `envelope.py`: `unwrap_dek`, `unwrap_dek_cascade`, `wrapped_dek_aad`; `recovery_slots.py`: `compute_slot_set_mac`, `canonical_slots`, `unlock_*_slot`; `crypt_core.py`: `_enforce_dek_slot_presence` (count 0 ⇒ no MAC check); 1.5.x: `secret_sharing.py` (`GF256`, `combine_shares`, `Share.from_json`), `recovery_slots.py`: `_shamir_kek` |
| §9.1 PQC hybrid | `pqc.py`: `PQCipher._decrypt_impl`, `_derive_symmetric_key`, `normalize_algorithm_name`; `crypt_core.py`: `decrypt_file` (private-key unwrap, `# DO NOT CHANGE` block) |
| §9.2 recipient | `crypt_core.py`: `decrypt_file_asymmetric`; `asymmetric_core.py`: `PasswordWrapper.unwrap_password`, `_wrap_info_v3`, `MetadataCanonicalizer`; `pqc_signing.py`: `LIBOQS_SIG_NAMES` (ML-DSA-* → Dilithium*) |
| §10 hashes | `crypt_core.py`: `calculate_hash`, `decrypt_file` post-decrypt check; `streaming.py` hash check |
| §13 vectors | `unittests/testfiles/format_spec/` (+ `manifest.json`, `pepper_kat.json`, key files), `unittests/testfiles/format_versions/`, `unittests/test_format_spec_vectors.py`, `unittests/test_format_md_integrity.py` (structural lint of this document), `scripts/format_spec_section.py` (section renderer) |
| §14.1 version gate | `crypt_core.py`: `encrypt_file` (`LATEST_STABLE_FORMAT_VERSION`, the `format_version` / `xor_mode` / `allow_insecure_legacy_xor` checks, streaming version force) |
| §14.2 metadata | `crypt_core.py`: `create_metadata_v6` (single cipher, PQC), `create_metadata_v8` (cascade, streaming), the envelope / `xchacha_nonce_format` / `xor_mode` stamps at the end of `encrypt_file`, `json.dumps(metadata)` + `base64.b64encode` + `b":"` assembly; `_reject_unapplied_hash_rounds`, `_kdf_security_preflight_independent` |
| §14.3 randomness | every `secrets.token_bytes` call in `crypt_core.encrypt_file` (`get_algorithm_nonce`), `cascade.py`, `streaming.py` (`StreamingEncryptor.__init__`), `envelope.py` (`generate_dek`, `wrap_dek`), `recovery_slots.py` (`build_*_slot`, `generate_recovery_code`), `pqc.py` (`PQCipher.encrypt`), `asymmetric_core.py` (`PasswordWrapper.wrap_password`), `hidden_header.py` (`wrap_hidden`); 1.5.x `secret_sharing.py` (`split_secret`, `secrets.randbelow`) |
| §14.5 single cipher | `crypt_core.py`: `encrypt_file` → `do_encrypt` dispatch, `get_algorithm_nonce`, `XChaCha20Poly1305` (format 2), `CamelliaCipher` (blocked); `algorithm_warnings.is_encryption_blocked_for_algorithm` |
| §14.6 cascade | `cascade.py`: `CascadeEncryption.encrypt`, `CascadeKeyDerivation.derive_layer_keys`, `get_total_overhead`; `cascade_validator.py`; `registry/cipher_registry.py` (`generate_nonce`, `nonce_size`) |
| §14.7 streaming | `streaming.py`: `StreamingEncryptor.encrypt_file`, `encrypt_chunk`, `get_chunk_count`, `should_use_streaming`, `STREAMING_SUPPORTED_ALGORITHMS`; 1.5.x `derive_chunk_cascade_salt`, `CASCADE_NONCE_SCHEME_PER_CHUNK` |
| §14.8 envelope | `crypt_core.py`: `encrypt_file` envelope block; `envelope.py`: `generate_dek`, `wrap_dek`, `wrap_dek_cascade`, `wrapped_dek_aad`, `envelope_aad`; `recovery_slots.py`: `compute_slot_set_mac` |
| §14.9 slots | `recovery_slots.py`: `build_recovery_slots`, `build_passphrase_slot`, `build_recovery_code_slot`, `generate_recovery_code`, `build_pqc_slot`; 1.5.x `build_shamir_slot`, `secret_sharing.split_secret`; `crypt_core.add_recovery_slots` (random ids, re-wrap) |
| §14.10 PQC hybrid | `pqc.py`: `PQCipher.generate_keypair`, `encrypt`, `_derive_symmetric_key`; `crypt_core.py`: `encrypt_file` private-key wrap (`# DO NOT CHANGE` block), `pqc_algo_map` |
| §14.11 recipient | `crypt_core.py`: `encrypt_file_asymmetric`; `asymmetric_core.py`: `PasswordWrapper.wrap_password`, `_wrap_info_v3`, `MetadataCanonicalizer`; `pqc_signing.py` |
| §14.12 hidden | `hidden_header.py`: `wrap_hidden`, `_subkeys`, `derive_outer_key`; `crypt_core.py`: the `hidden_header` branch of `encrypt_file` / `encrypt_file_asymmetric`; `streaming.py` (empty-body wrap) |
| §14.13 armor | `armor.py`: `armor`, `_crc24_line`, `armor_file` |
| §14.17 writer KATs | `scripts/format_spec_writer_kat.py` (injection seams, manifest), `unittests/testfiles/format_spec/writer_kat/`, `unittests/test_format_writer_kats.py` |

---

## References

- RFC 2119 / RFC 8174 — requirement keywords
- RFC 4648 — Base64 (§4 standard alphabet, §5 URL-safe alphabet used only by Fernet keys)
- RFC 5869 — HKDF; RFC 5297 — AES-SIV; RFC 8452 — AES-GCM-SIV; RFC 8439 — ChaCha20-Poly1305 and Poly1305
- draft-irtf-cfrg-xchacha-03 — XChaCha20-Poly1305 and HChaCha20
- RFC 9106 — Argon2; RFC 7914 — scrypt; RFC 8018 — PBKDF2; RFC 4880 §6.1 — CRC-24
- Boneh, Corrigan-Gibbs, Schechter — "Balloon Hashing" (Appendix B follows the reference implementation, not the paper's exact variant)
- Skein 1.3 (Ferguson, Lucks, Schneier, Whiting, Bellare, Kohno, Callas, Walker: "The Skein Hash Function Family", version 1.3, 2010-10-01), §3.3 Threefish; known answers pinned in §7.1.3; tevador/RandomX v1.1.10
- CRYSTALS-Dilithium round-3 submission (liboqs `Dilithium2/3/5`) — the recipient-mode signature scheme behind the `ML-DSA-*` names (§9.2)
- `SPEC_REVIEW_HANDOFF.md` (repository root) — independent Go clean-room review of spec 1.1; finding IDs A-*/B-* cited in this document
- FIPS 203 (ML-KEM), FIPS 204 (ML-DSA); Fernet specification (github.com/fernet/spec)
- Fernet token format: version byte 0x80, 64-bit timestamp, 128-bit IV, AES-128-CBC, HMAC-SHA256
- Internal: [SECURITY.md](../../SECURITY.md), [HIDDEN_HEADER.md](HIDDEN_HEADER.md), [RECOVERY_SLOTS.md](RECOVERY_SLOTS.md)
