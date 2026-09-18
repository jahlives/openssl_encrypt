# openssl_encrypt — On-Disk Format Specification

> **Spec version:** 1.2 (2026-09-18) — 1.1 plus the resolutions of the independent Go clean-room review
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
> **Audience:** anyone implementing an independent **decryptor**. This document is
> self-contained: it names every byte, every hash and KDF input, and every default.
> Nothing in it requires reading the openssl_encrypt source. A maintainer-oriented map
> from sections to source files is in Appendix C.
> **Normative range:** format_version **14** and **13** are specified completely.
> **12** (streaming) is specified. Versions 3–11 are described in Appendix A so
> that old files can be read; they are not the main path.
> **Out of scope:** encryption-side behaviour that is not needed to decrypt,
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
5  if metadata.mode == "asymmetric":       go to §9.2 (PQC recipient mode)
6  if metadata.encryption.algorithm is a PQC hybrid id:   go to §9.1
7  key = derive_key(password, metadata)                                                   (§5)
8  if metadata.encryption.wrapped_dek:     key = unwrap_DEK(key, metadata); aad = envelope_aad(metadata)   (§8, §6.2)
   elif metadata.aead_binding == true:     aad = metadata_b64 bytes                      (§6.1)
   else:                                   aad = none
9  if metadata.streaming.enabled:          plaintext = decrypt_stream(payload, key, aad, metadata)   (§7.3)
   elif metadata.encryption.cascade:       plaintext = decrypt_cascade(base64_decode(payload), key, aad, metadata)  (§7.2)
   else:                                   plaintext = decrypt_single(base64_decode(payload), key, aad, metadata)   (§7.1)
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
  padding). Every binary metadata field uses this alphabet. Fernet keys use
  the URL-safe alphabet (§5.5); that is the only exception.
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
ignore them. `hash_len` in `argon2`/`randomx` is informational (the derivation
uses the cipher's key length).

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
`dek_slots_mac`) are additive under `encryption` (§8). Pepper fields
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
              = top-level pbkdf2_iterations on a v3 file (Appendix A.1), else 0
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
(§5.3 step 3) and does **not** count as key stretching (§5.5). No independent-
path file with `rounds: 0` exists (the writer fails); a reader MUST reject such
an entry on the independent path (the reference raises a validation error).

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
  randomx:  rounds (default 1), mode (default "light"), height (default 1), hash_len (default key_length)
            cur = x;  s = cs(randomx)
            repeat rounds times:  cur = RandomX_KDF(cur, s, mode, hash_len)   (§5.7);  s = cur[0:32]
            C_randomx = N(cur)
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
hkdf:     algorithm = kdf_config.hkdf.algorithm (sha256 default; sha224/384/512 allowed); info = kdf_config.hkdf.info or b"openssl_encrypt_hkdf"; rounds (default 1)
          for i in rounds: p = HKDF-algorithm(ikm = p, salt = s_i, info, len = key_length)
randomx:  s_0 = SHA256(salt || p[0:16] || b"randomx_salt")[0:16];  s_i (i ≥ 1) = p[0:32]
          for i in rounds: p = RandomX_KDF(p, s_i, mode, hash_len)   (§5.7; defaults as in §5.2)
pbkdf2:   rounds = pbkdf2_rounds (§5.1: object form; boolean true = 1 round; v3 top-level); active iff rounds > 0
          for i in rounds: p = PBKDF2-HMAC-SHA256(password = p, salt = s_i, iterations = 1, dklen = key_length)
after each ACTIVE KDF stage (even one whose rounds is 0):  acc.append( N(p) )
```

**Step 4: combine.**

```
v == 13 (and v == 10, 8 — Appendix A.4):   K = XOR(acc)            (v < 13 first appends N(p) once more)
v == 9 and v <= 7:                          K = p                   (no accumulator at all)
```

**Step 5: finalise** — the sequential path's finalisation depends on which
stages ran (§5.5).

### 5.4 Key length by algorithm (both paths)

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
scrypt, hkdf or randomx ran. A `pbkdf2` stage counts **only** when the file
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
    everything else:                        key = K                                             (key_length bytes)
    then threefish-512 / threefish-1024:    key = HKDF-SHA256(ikm = K, salt = salt, info = b"threefish-…-key-expansion", len = 64 / 128)
```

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
`hsm_config.slot`) for a hardware pepper, and/or `pepper_plugin` +
`pepper_name` for a server-held pepper. Obtaining the bytes (device
challenge-response, server unwrap governed by `pepper_wrap_version`) is out of
scope. What enters the derivation:

```
pepper = hsm_pepper || remote_pepper          (each absent part is empty; result absent if both are)
lengths: FIDO2 32 bytes, YubiKey / OnlyKey 20 bytes, PIV 32 bytes; the reader accepts 16..128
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
return h[0:hash_len]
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
delete reduced["encryption"]["wrapped_dek"], ["dek_slots"], ["dek_slots_mac"], ["dek_slot_count"]  (if present)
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
| `aes-siv`             | **64** | 16, random and **not used** (the reference tries 0, then 12, then 16) | AES-SIV (RFC 5297) with the 64-byte key; the 16-byte SIV precedes the ciphertext inside the library blob; AAD is passed as a one-element list `[aad]` | yes |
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

format 1 (legacy; `xchacha_nonce_format` absent) — **[corrected in 1.2]**: the effective
ChaCha20-Poly1305 nonce is 12 bytes and the rule depends on where the ciphertext sits:
    one-shot file (§7.1):    the stored nonce is 24 bytes;  n12 = blob[0:12]  — the FIRST 12 STORED BYTES, used directly, no HKDF;
                             ciphertext = blob[24:] (bytes 12..23 are ignored).  Older files stored 12 bytes: n12 = blob[0:12],
                             ciphertext = blob[12:]; the layouts are told apart only by trial, 24-byte first, each authenticated.
    cascade layer (§7.2):    the layer's nonce prefix is 24 bytes;  n12 = HKDF-SHA256(ikm = key, salt = nonce[0:16], info = nonce[16:24], len = 12);
                             ciphertext = data[24:]
    streaming chunk (§7.3):  nonce_size = 12; the derived 12-byte chunk nonce is n12 directly
    plaintext = ChaCha20-Poly1305-decrypt(key, n12, ciphertext, aad)
```

Spec 1.1 described the HKDF funnel for one-shot files. That was wrong: the
reference reader hands the cipher only the first 12 of the 24 stored bytes
(`get_nonce_size` → `(24, 12)`), and the funnel is reached only through the
cascade layer class, which receives the full 24-byte prefix. All three rules
are pinned by the 1.4.x fixtures under `testfiles/xchacha_legacy/` (§13.47).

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
block = 64 (Threefish-512) or 128 (Threefish-1024) bytes;  nonce = 32 or 64 bytes
tweak   = nonce[0:16]
counter = nonce[16:] padded with zero bytes to one block;  counter[block-16 : block-8] = uint64_le(i) for block i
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
  ciphertext = the block above (keystream block 0 XOR zeros);
  poly_key   = 7f54cf1c204213eac33dbede00b65034bee18b842ef5443a84fbddee4d684984   (512)
             = 8310ee2e3231fd0e8f9e41a35783f783b61dd2f111917856eda9d76e906db3c7   (1024)
  tag        = 1d70d11328ea5a8a2c410895f671d43e (512);  764aa361c1d9e06ce807a123c0ea81b8 (1024)
```

Production ciphertext material for both sizes (nonce, ciphertext, tag,
`poly_key`, keystream block 0) is in §13.19 and §13.20; §13.32 exercises the
64-byte key derived from a Base64 text.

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
`nonce_i` is informational for decryption (the stored prefix is used). Cascade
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
    DEK = CascadeDecrypt(ciphertext = base64_decode(wrapped_dek), master_key = wrap_key,
                         master_salt = b"oesc.envelope.cascade-wrap.salt1" (32 bytes),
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
| `encryption_data` | data cipher id: `aes-gcm` (default), `aes-gcm-siv`, `aes-siv`, `chacha20-poly1305`, `xchacha20-poly1305` (nonce-format-1 construction), `aes-ocb3` [1.4.x only]; 1.5.x also `threefish-512/1024` |
| `pqc_keystore_key_id` | keystore lookup alternative (out of scope) |

```
1. key      = §5 key for encryption.algorithm (key_length 32)
2. wrapped  = base64_decode(pqc_private_key);  kk = SHA3-256(key)
   private  = AES-256-GCM-decrypt(kk, wrapped[0:12], wrapped[12:], aad = none)
              (if that fails, retry with nonce = wrapped[0:12] and ciphertext = wrapped[16:] — 16-byte-nonce files)
3. kem      = liboqs mechanism for the algorithm id: ml-kem-512-* → ML-KEM-512, ml-kem-768-* → ML-KEM-768,
              ml-kem-1024-* → ML-KEM-1024, hqc-*-hybrid → HQC-128/192/256, kyber*-hybrid → the ML-KEM of the same size
4. payload  = base64_decode(payload text)
   ct_len   = KEM ciphertext length of the mechanism (fixed per algorithm, no length prefix on disk)
   encaps   = payload[0:ct_len];  nonce = payload[ct_len : ct_len+12];  ct = payload[ct_len+12:]      (nonce is always 12 bytes here)
5. ss       = KEM-decapsulate(kem, private, encaps)
6. v >= 14:      dk = HKDF-SHA256(ikm = ss, salt = none, len = 32,
                                  info = b"openssl_encrypt.kem.v14|" || kem_name || b"|" || encryption_data || b"|ct=" || SHA256(encaps))
   12 <= v < 14: dk = HKDF-SHA256(ikm = ss, salt = none, len = 32, info = b"openssl_encrypt-kem-key-" || kem_name)
                 if the AEAD tag then fails: retry once with dk = SHA256(ss)          (files written before 1.4.8)
   v < 12:       dk = SHA256(ss)
   (kem_name is the liboqs string, e.g. "ML-KEM-768"; encryption_data the id string, e.g. "aes-gcm"; the SHA-256 digest is raw bytes)
7. plaintext = AEAD(encryption_data)-decrypt(dk, nonce, ct, aad)           aad per §6 (metadata_b64 when aead_binding)
```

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
"hashes": { "encrypted_hash": "<hex>" },            // original_hash never written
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
5. payload = base64_decode(payload);  plaintext = AES-256-GCM-decrypt(key = dk[0:32], payload[0:12], payload[12:], aad = none)
   (the AES key is the first 32 bytes of the Base64 TEXT, a historical quirk that is normative)
```

**Fingerprint construction is outside this file-format specification.** The
`key_id` strings are opaque identifiers produced by the identity store
(colon-separated lowercase hex digests of the public key material); a
decryptor selects its recipient entry by exact string comparison with the
`key_id` the caller supplies for its own identity, and never needs to
recompute a fingerprint from key bytes.

---

## 10. After decryption: hashes and plaintext

`hashes` is a JSON object with two optional SHA-256 hex digests. Neither is
required for a correct decryption; the AEAD tag (or the Fernet HMAC) is the
integrity mechanism.

| Field            | When present                          | Reader behaviour |
|------------------|---------------------------------------|------------------|
| `original_hash`  | files written before 2026-08 (symmetric); never on asymmetric files | if present, `SHA256(plaintext)` hex MUST equal it (the reference compares in constant time, except on the streaming path). If absent, no check. Writers stopped emitting it because it is an unkeyed plaintext-confirmation oracle. |
| `encrypted_hash` | only when `aead_binding` is false/absent (Fernet, Camellia, pre-binding files) | presence is validated against `aead_binding` (§6); the reference reader does **not** compare it against the ciphertext. A decryptor MAY verify `SHA256(payload blob)` against it. |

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
`hqc-128-hybrid`, `hqc-192-hybrid`, `hqc-256-hybrid`; legacy
`kyber512-hybrid`, `kyber768-hybrid`, `kyber1024-hybrid` (read as the ML-KEM
equivalents on both lines).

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

**Hash stages:** §5.1. **KDFs:** §5.1. **`hkdf_hash` (cascade):** `sha256`,
`sha384`, `sha512`, `sha3-256`, `sha3-384`, `sha3-512`, `blake2b`, `blake2s`.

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

---

## 13. Worked vectors

### 13.0 Coverage matrix

Three levels of evidence are distinguished: a path may be **normatively specified** by this document, **clean-room tested** (decrypted by `docs/examples/cleanroom_decryptor.py`, which imports nothing from the package), and backed by a **golden vector** in the repository (the vectors of this section or the tool's own fixtures). A row is clean-room tested only when the independent implementation decrypted a production-written fixture or reproduced a published known answer; code that merely exists does not count. Two independent reviews back this matrix: the Python clean-room decryptor above and the Go clean-room implementation whose report is `SPEC_REVIEW_HANDOFF.md` (repository root; written from spec 1.1 alone, it drove the 1.2 clarifications and is kept unchanged). Rows with "no" in the third column are specified but not independently exercised; rows with "no" in the fourth column cannot be tested by anyone until a fixture exists.

| Area | Normatively specified | Clean-room tested | Golden vector available |
|---|:-:|:-:|---|
| v14 independent-XOR (TLV seed, per-component salts) | yes | yes | yes (13.1, 13.2, fixture corpus) |
| v13 sequential-XOR incl. PBKDF2 flag variant | yes | yes | yes (13.3, 13.4) |
| v13 sequential hash buffer: long digest into a short buffer, unchanged tail, key order (A-1) | yes | yes | yes (13.28, 13.29) |
| v13 sequential, no KDF stage: Base64-text key for fernet / threefish / cascade / PQC hybrid (A-2) | yes | yes | yes (13.31–13.34) |
| v13 sequential, no KDF stage with xchacha / aes-gcm-siv / aes-ocb3 | specified as unreachable, MUST reject | n/a | none can exist |
| v13 independent, v12, v11 (shared salt), v10 (A.4 cancellation), v9 (no XOR) | yes | yes | yes (13.30, fixture corpus) |
| PBKDF2 activation by rounds (B-54); boolean form = one round (A.6) | yes | rounds form yes; boolean form no (no writer can produce it) | rounds form yes (13.4); boolean form none |
| Hash stages sha256, blake3 | yes | yes | yes (13.2, 13.3) |
| Hash stages sha512, sha3_256, sha3_512, blake2b, shake256 (incl. keyed round rules) | yes | yes | yes (13.29 sequential, 13.35 independent, 13.40 sha3_512) |
| Whirlpool [1.4.x only] | yes | yes | yes (13.36) |
| Argon2, scrypt, HKDF, Balloon (rounds ignored, A-9), RandomX, PBKDF2 | yes | yes | yes (13.2–13.6) |
| KDF entry `enabled: true, rounds: 0` (sequential) | yes | yes (not published) | no |
| Hardware / remote pepper mixing | yes | yes (derivation layer, deterministic fake pepper bytes; no device) | yes (13.48, `pepper_kat.json`) |
| Non-ASCII UTF-8 password, no normalisation (A-8) | yes | yes | yes (13.41) |
| AES-GCM, AES-GCM-SIV, AES-SIV, ChaCha20-Poly1305, XChaCha (format 2), Fernet | yes | yes | yes (13.1, 13.7–13.9, 13.17, 13.18) |
| Threefish-512 / -1024: block-cipher known answers, production nonce / ciphertext / tag / poly key (B-57) | yes | yes | yes (§7.1.3, 13.19, 13.20, 13.32) |
| XChaCha nonce format 1: one-shot, cascade layer, streaming chunk | yes | yes | yes (13.47; `testfiles/xchacha_legacy/`) |
| Camellia, AES-OCB3 (legacy) | yes | no (1.4.x refuses to write either; no historical Camellia fixture) | AES-OCB3 yes (`testfiles/v5/`), Camellia none |
| Cascade (non-streaming), canonical names | yes | yes | yes (13.10) |
| Cascade with alias names in `cipher_chain` (A-4) | yes | yes | yes (13.37; `xchacha_legacy/cascade_*`) |
| Streaming, single cipher | yes | yes | yes (13.11, 13.12) |
| Streaming AES-SIV (derived nonce discarded, A-3) | yes | yes | yes (13.38) |
| Cascade over streaming, 1.4.x rule | yes | yes | yes (13.39, three chunks) |
| Cascade over streaming, 1.5.x scheme 2 | yes | yes | yes (13.21, written by 1.5.x) |
| Cascade over streaming, 1.5.x scheme 1 | yes | no (no writer exists any more) | no |
| Hidden container keyless / keyed | yes | yes | yes (13.13, 13.14) |
| ASCII armor (header-line rule A-7: specified, never written) | yes | yes (no header lines) | yes (13.15) |
| Envelope, main-password path incl. slot-set MAC | yes | yes | yes (13.16) |
| Envelope with `dek_slot_count` 0, no MAC (A-6) | yes | yes | yes (13.43) |
| Envelope, aes-siv bulk with the 32-byte DEK (B-40) | yes | yes | yes (13.42) |
| Recovery-slot unlock: passphrase, recovery_code | yes | yes | yes (13.22, 13.23) |
| Recovery-slot unlock: pqc | yes | yes | yes (13.44) |
| Recovery-slot unlock: shamir (1.5.x; share format §8.2) | yes | yes | yes (13.46; `testfiles/recovery_slots/shamir*`) |
| PQC hybrid single-keypair: v14 transcript binding, v13 HKDF, v13 legacy retry, sequential path | yes | yes | yes (13.24–13.26, 13.34) |
| PQC recipient mode, wrap_version 3 (Dilithium3 signature, raw-ciphertext digest, B-55) | yes | yes | yes (13.45) |
| PQC recipient mode, wrap_version 2 / absent | yes | no | yes (`testfiles/asymmetric_wrap/`) |
| Canonical JSON with non-integer numbers (A-5) | prohibited; MUST reject | n/a | none can exist |
Every file below is committed under `openssl_encrypt/unittests/testfiles/format_spec/` — this section's own vectors (45-byte plaintext `plain.txt`; §13.39 uses the 2160-byte `plain_2chunks.txt`), and under `format_spec/corpus/` line-independent snapshots of the cited fixture-corpus files (57-byte `plaintext.bin`) and recovery-slot files, taken from the 1.4.x tree; the per-line corpora `…/testfiles/format_versions/` and `…/testfiles/recovery_slots/` differ between 1.4.x and 1.5.x and are NOT the files whose values are published here. §13.47 cites `…/testfiles/xchacha_legacy/`, identical on both lines. All were produced by openssl_encrypt 1.4.x (13.21 and 13.46 by 1.5.x) and decrypted by an implementation written from this document alone (`openssl_encrypt/docs/examples/cleanroom_decryptor.py`), which also recorded the intermediate values; `scripts/format_spec_section.py` renders a section from a fixture. Every standard-container vector also publishes its literal header (`metadata_b64`), which is the §6.1 AAD and lets the bulk layer be reproduced without the repository. Byte values are hex; `C.*` are the XOR components of §5.2, `acc.*` the accumulator snapshots of §5.3, `K` the combined value and `key` the final cipher key (for Fernet, the 44-byte Base64 text shown as hex).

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
| `cascade.layer0.key` | `65018eddf71cbc4cbcce288dbd7cfa5027b53bf923790f263a1da6492e29dbc6` |
| `cascade.layer0.salt` | `52c6972c9950eed32c5a8fe926c74a3879b9671f293f98031993694dbe45bf60` |
| `cascade.layer1.key` | `2690c9a711c10b1dd9b1a9271c97190f7a399bf57787d5079d7184e2256bdfca` |
| `cascade.layer1.salt` | `d810b799e8b7083b20788ec9186bc12d089e5deec7f3fe9586a2df37ec5b4dd2` |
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

---

## Appendix A. Legacy format versions 3–11

Everything here is read-only compatibility. A prototype MAY skip it.

### A.1 Metadata shapes

- **v3 (flat):** top-level `salt`, `algorithm`, `hash_config` as `{name: rounds_int}`,
  `original_hash`, `encrypted_hash`, `pbkdf2_iterations` (int), flat
  `scrypt` / `argon2` / `balloon` objects, `pqc_*` fields at top level. Read it
  by mapping into the v4 shape: `derivation_config = {salt, hash_config:
  {name: {rounds}}, kdf_config: {pbkdf2: {rounds: pbkdf2_iterations}, scrypt,
  argon2, balloon}}`, `hashes = {original_hash, encrypted_hash}`,
  `encryption = {algorithm, pqc_*}`. `aead_binding` is always false for v1–v3.
- **v4:** the nested shape of §4 without `encryption_data`. **v5:** adds
  `encryption.encryption_data`. **v6:** adds `encryption.hsm_plugin`,
  `hsm_config.slot`, `pepper_plugin`, `pepper_name`, `derivation_config.keystore_id`.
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

For argon2, balloon, scrypt, hkdf and pbkdf2 rounds `i ≥ 1`:
`s_i = SHA256(salt || ascii(i))[0:16]` instead of `p[0:16]`. For blake2b and
blake3 rounds `i ≥ 1`: `k = SHA256(salt || ascii(i))` instead of `buf[0:32]`.
RandomX always uses the chained rule of §5.3. Round 0 is unchanged.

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
Whirlpool module was missing at encryption time, some releases silently
substituted SHA-512 for the stage; the 1.4.x reference reproduces that only
when the environment variable `OPENSSL_ENCRYPT_ALLOW_WHIRLPOOL_SHA512_FALLBACK=1`
is set and otherwise fails closed; that substitution and its gate exist only
on the sequential chain (§5.3). On the independent path Whirlpool is applied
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
The simulation payload forms are not decryptable in normal operation.
Recipient-mode signatures of every version are CRYSTALS-Dilithium round 3
under the `ML-DSA-*` names (§9.2).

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
| §5.5 finalisation | `crypt_core.py`: `generate_key` tail (`KeyStretch.key_stretch` / `hash_stretch` branches), `generate_key_independent_xor` step 5; `XChaCha20Poly1305.__init__` (32-byte check that makes the A-2 rows unreachable) |
| §5.6 peppers | `crypt_core.py`: `_combine_peppers`, `_resolve_hsm_slot`, `_unwrap_remote_pepper`; `plugins/hsm/*` |
| §5.7 / App. B | `randomx.py`: `randomx_kdf`, `_generate_seed_hash`; `balloon.py`: `_balloon`, `balloon_m`, `hash_func` |
| §6 AAD | `crypt_core.py`: `decrypt_file` (`aad_for_decrypt`), `is_aead_algorithm`; `envelope.py`: `envelope_aad` |
| §7.1 ciphers | `crypt_core.py`: `decrypt_file` dispatch, `get_nonce_size` (`(24, 12)` for XChaCha format 1), `XChaCha20Poly1305._process_nonce` (reached only with 12 bytes on this path), `CamelliaCipher`; `xchacha.py` (format 2); `registry/cipher_registry.py` (`XChaCha20Poly1305._process_nonce`: the cascade-layer HKDF funnel; alias table); `threefish_native/src/threefish_aead.rs` |
| §7.2 cascade | `cascade.py`: `CascadeKeyDerivation.derive_layer_keys`, `CascadeEncryption.decrypt` |
| §7.3 streaming | `streaming.py`: `StreamingDecryptor.decrypt_file`, `derive_chunk_nonce`, `build_chunk_aad`, `_derive_hmac_key`; 1.5.x: `derive_chunk_cascade_salt` |
| §8 envelope | `envelope.py`: `unwrap_dek`, `unwrap_dek_cascade`, `wrapped_dek_aad`; `recovery_slots.py`: `compute_slot_set_mac`, `canonical_slots`, `unlock_*_slot`; `crypt_core.py`: `_enforce_dek_slot_presence` (count 0 ⇒ no MAC check); 1.5.x: `secret_sharing.py` (`GF256`, `combine_shares`, `Share.from_json`), `recovery_slots.py`: `_shamir_kek` |
| §9.1 PQC hybrid | `pqc.py`: `PQCipher._decrypt_impl`, `_derive_symmetric_key`, `normalize_algorithm_name`; `crypt_core.py`: `decrypt_file` (private-key unwrap, `# DO NOT CHANGE` block) |
| §9.2 recipient | `crypt_core.py`: `decrypt_file_asymmetric`; `asymmetric_core.py`: `PasswordWrapper.unwrap_password`, `_wrap_info_v3`, `MetadataCanonicalizer`; `pqc_signing.py`: `LIBOQS_SIG_NAMES` (ML-DSA-* → Dilithium*) |
| §10 hashes | `crypt_core.py`: `calculate_hash`, `decrypt_file` post-decrypt check; `streaming.py` hash check |
| §13 vectors | `unittests/testfiles/format_spec/` (+ `manifest.json`, `pepper_kat.json`, key files), `unittests/testfiles/format_versions/`, `unittests/test_format_spec_vectors.py`, `unittests/test_format_md_integrity.py` (structural lint of this document), `scripts/format_spec_section.py` (section renderer) |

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
