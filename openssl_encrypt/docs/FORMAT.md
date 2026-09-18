# openssl_encrypt — On-Disk Format Specification

> **Spec version:** 1.1 (2026-09-18) — 1.0 plus the coverage matrix (§13.0), ten more vectors and clarifications from external review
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
  serialisation produced by Python's `json.dumps` with those arguments: keys
  sorted, no whitespace, non-ASCII characters escaped as `\uXXXX`. Where a
  section says the AAD is "the literal bytes from the file", no
  re-serialisation may be used.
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
[Key: value header lines, terminated by one blank line]   (optional, never written)
<base64, 64 characters per line, last line may be shorter>
=XXXX                                                     (optional CRC-24 line)
-----END OPENSSL-ENCRYPT <LABEL>-----
```

- `<LABEL>` is `MESSAGE` for ciphertext (`SIGNATURE` is used for detached
  signatures, which are out of scope). The END marker MUST carry the same label.
- Line endings `\r\n` and `\r` are normalised to `\n`; every line is stripped.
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
rounds(name) = hash_config[name].rounds, 0 if absent
enabled(name) = kdf_config[name].enabled, false if absent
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
(sequential path only, no longer written).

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
            cur = x;  s = cs(argon2)
            repeat rounds times:  cur = Argon2(type)(secret = cur, salt = s, time_cost, memory_cost, parallelism, hash_len = key_length);  s = cur[0:32]
            C_argon2 = cur
  scrypt:   C_scrypt = scrypt(password = x, salt = cs(scrypt), n (default 32768), r (default 8), p (default 1), dklen = key_length)
            (rounds is ignored; a single call)
  balloon:  space_cost (REQUIRED at v ≥ 14; default 16 below), time_cost (default 20), delta (default 4)
            b = Balloon(password = hex(x) as ASCII text, salt = cs(balloon), space_cost, time_cost, delta)      (Appendix B, single instance)
            C_balloon = b if len(b) == key_length else HKDF-SHA256(ikm = b, salt = cs(balloon), info = b"balloon-hkdf-expand", len = key_length)
  hkdf:     C_hkdf = HKDF-SHA256(ikm = x, salt = cs(hkdf), info = kdf_config.hkdf.info if present else b"independent-xor-hkdf", len = key_length)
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

**Step 2: hash stages (`multi_hash_password`).** Only if at least one hash
stage has rounds > 0.

```
init = password || salt || (pepper or empty)
if rounds(blake3) > 0:  buf = init padded with zero bytes to max(64, len(init))          (v ≥ 7)
else:                   buf = init
stages are processed in the JSON key order of hash_config (insertion order matters here)
for each stage h with rounds(h) > 0, for i in 0 .. rounds(h)-1:
    sha256 / sha3_256:  out = H(buf)                       (32 bytes)
    sha512 / sha3_512:  out = H(buf)                       (64 bytes)
    blake2b:            k = SHA256(salt || ascii(i)) if i == 0 else buf[0:32];  out = BLAKE2b(buf, key = k[0:32], digest 64)
    blake3:             k = same rule;                         out = BLAKE3(buf, key = k[0:32], 64-byte output)
    shake256:           m = SHA256(salt || ascii(i)) if i == 0 else buf[0:32];  out = SHAKE256(buf || m, 64)
    whirlpool:          out = Whirlpool(buf)  [1.4.x only]
    buf[0:len(out)] = out                                  (the buffer keeps its length; bytes beyond len(out) are unchanged)
after each stage:  acc.append( N(buf) )
password' = buf                                           (the whole buffer, as the chained value)
```

If no hash stage is enabled, `password' = password || salt || (pepper or empty)`.

**Step 3: KDF stages**, in this fixed order: `argon2 → balloon → scrypt → hkdf → randomx → pbkdf2`, each only if enabled. `p` is the current chained value (initially `password'`).

```
round salt rule (all except randomx):  s_0 = salt;  s_i (i ≥ 1) = p[0:16]  where p is the value entering round i
argon2:   type: integer 2 → Argon2id, 1 → Argon2i, 0 → Argon2d (default 2); time_cost 3, memory_cost 65536 KiB, parallelism 4 (defaults); rounds (default 1)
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
pbkdf2:   rounds = kdf_config.pbkdf2.rounds (or legacy top-level pbkdf2_iterations)
          for i in rounds: p = PBKDF2-HMAC-SHA256(password = p, salt = s_i, iterations = 1, dklen = key_length)
after each KDF stage:  acc.append( N(p) )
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
search: it applies the loud variant when it runs with output enabled and the
quiet variant when quiet, unless the environment variable
`OPENSSL_ENCRYPT_LEGACY_QUIET_KDF_FALLBACK` (`1` = quiet, `0` = loud) pins
one. A third-party decryptor SHOULD try the quiet variant (`key_stretch`
false) and, if the payload fails to authenticate, the loud variant.

```
if not key_stretch:                          (no KDF ran, hash rounds or not)
    aes-gcm, camellia, chacha20-poly1305:   key = SHA256(K)
    aes-siv:                                key = SHA512(K)
    everything else, including fernet:      key = standard_b64( SHA256(K) )              (NOT the URL-safe alphabet)
else:
    fernet:                                 key = urlsafe_b64(K)
    everything else:                        key = K
then for threefish-512 / threefish-1024:    key = HKDF-SHA256(ikm = key, salt = salt, info = b"threefish-…-key-expansion", len = 64 / 128)
```

The Fernet key is the 44-byte Base64 text itself (§7.1.2).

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
Consistency rule enforced by the reference reader: when `aead_binding` is
true, `hashes.encrypted_hash` MUST be absent; when it is false or absent,
`hashes.encrypted_hash` MUST be present (§10).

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

format 1 (legacy):
    if the stored nonce is 24 bytes:
        n12 = HKDF-SHA256(ikm = key, salt = nonce[0:16], info = nonce[16:24], len = 12)
    else (12-byte stored nonce): n12 = nonce
    plaintext = ChaCha20-Poly1305-decrypt(key, n12, ciphertext, aad)
```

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
padding). Known-answer vectors for both sizes are in §13.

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

Chunk ciphertexts MUST be authenticated individually before use, and the
trailer HMAC MUST verify before any plaintext is released to the caller (the
reference writes to a temporary file and renames only after the trailer
check). Streaming supports only AEAD algorithms.

**Cascade over streaming.** Each chunk is one cascade ciphertext (§7.2) under
`master_key = key`. The cascade salt differs per line, and files written by
one line are **not** readable by the other:

| Writer | `streaming.cascade_nonce_scheme` | cascade salt for chunk i |
|--------|----------------------------------|--------------------------|
| 1.4.x  | absent                           | `cascade_salt \|\| nonce_i` (the HKDF chunk nonce appended to the file's `cascade_salt`) |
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
it is the cascade master key.

**Slot-set integrity (mandatory, fail-closed, checked right after the DEK is
recovered):**

```
mac_key = HKDF-SHA256(ikm = DEK, salt = none, info = b"openssl_encrypt.envelope.slot-set-mac.v1", len = 32)
canon   = JSON(dek_slots, sort_keys, separators (",", ":"), ensure_ascii)   as UTF-8
expected = HMAC-SHA256(mac_key, canon)

if dek_slot_count present:  require len(dek_slots) == dek_slot_count
                            if dek_slot_count > 0: require dek_slots_mac == expected (constant time)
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
| `shamir`        | `shamir: {threshold, num_shares, key_id?}`, shares out of band | written and unlocked by 1.5.x only; 1.4.x lists but cannot unlock such a slot |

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
     require ML-DSA-65-verify(sender public key, canon, base64_decode(signature.value))
3. ss = ML-KEM-decapsulate(entry.kem_algorithm, own private key, base64_decode(entry.encapsulated_key))
   ep = base64_decode(entry.encrypted_password);  nonce = ep[0:12];  ct = ep[12:]
   if wrap_version present:  require wrap_version == 3 (integer), then
        wk = HKDF-SHA256(ikm = ss, salt = none, len = 32,
                         info = b"openssl_encrypt.password_wrap.v3|" || kem_algorithm || b"|ct=" || SHA256(encapsulated_key))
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
A reader MUST accept the aliases.

**KEMs (liboqs names used for decapsulation):** `ML-KEM-512`, `ML-KEM-768`,
`ML-KEM-1024`, `HQC-128`, `HQC-192`, `HQC-256`. Recipient mode uses
`ML-KEM-768` and signs metadata with `ML-DSA-65`.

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

Three levels of evidence are distinguished: a path may be **normatively specified** by this document, **clean-room tested** (decrypted by `docs/examples/cleanroom_decryptor.py`, which imports nothing from the package), and backed by a **golden vector** in the repository (the vectors of this section or the tool's own fixtures). What has been demonstrated: the specification is sufficient to implement, independently, the symmetric v12–v14 paths including KDF composition, hidden containers, streaming, cascades, envelope files with recovery-slot unlock, Threefish and the PQC hybrid single-keypair path, plus selected legacy paths. Rows with "no" in the third column are specified but not independently exercised; rows with "no" in the fourth column cannot be tested by anyone until a fixture exists.

| Area | Normatively specified | Clean-room tested | Golden vector available |
|---|:-:|:-:|---|
| v14 independent-XOR (TLV seed, per-component salts) | yes | yes | yes (13.1, 13.2, fixture corpus) |
| v13 sequential-XOR incl. PBKDF2 flag variant | yes | yes | yes (13.3, 13.4) |
| v13 independent, v12, v11 (shared salt), v9 (no XOR) | yes | yes | yes (fixture corpus) |
| Hash stages sha256, blake3 | yes | yes | yes (13.2, 13.3) |
| Hash stages sha512, sha3_256, sha3_512, blake2b, shake256, whirlpool | yes | no (same construction, no vectors) | no |
| Argon2, scrypt, HKDF, Balloon, RandomX, PBKDF2 | yes | yes | yes (13.2–13.6) |
| AES-GCM, AES-GCM-SIV, AES-SIV, ChaCha20-Poly1305, XChaCha (format 2), Fernet | yes | yes | yes (13.1, 13.7–13.9, 13.17, 13.18) |
| Threefish-512 / -1024 (CTR + Poly1305, pure-Python block cipher) | yes | yes | yes (13.19, 13.20) |
| XChaCha nonce format 1 | yes | no (1.4.x-only legacy) | yes (`testfiles/xchacha_legacy/`) |
| Camellia, AES-OCB3 (legacy) | yes | no (1.4.x-only legacy) | AES-OCB3 yes (`testfiles/v5/`), Camellia none |
| Cascade (non-streaming) | yes | yes | yes (13.10) |
| Streaming, single cipher | yes | yes | yes (13.11, 13.12) |
| Cascade over streaming, 1.4.x rule | yes | no (one-line variant of 13.21) | no |
| Cascade over streaming, 1.5.x scheme 2 | yes | yes | yes (13.21, written by 1.5.x) |
| Cascade over streaming, 1.5.x scheme 1 | yes | no (early 1.5.x files only) | no |
| Hidden container keyless / keyed | yes | yes | yes (13.13, 13.14) |
| ASCII armor | yes | yes | yes (13.15) |
| Envelope, main-password path incl. slot-set MAC | yes | yes | yes (13.16) |
| Recovery-slot unlock: passphrase, recovery_code | yes | yes | yes (13.22, 13.23) |
| Recovery-slot unlock: pqc | yes | no | no |
| Recovery-slot unlock: shamir (1.5.x only) | yes | no | yes (`testfiles/recovery_slots/shamir*.enc` + shares) |
| PQC hybrid single-keypair: v14 transcript binding, v13 HKDF, v13 legacy retry | yes | yes | yes (13.24–13.26) |
| PQC recipient mode (wrap_version 3/2/1) | yes | no (needs identities) | yes, wrap_version 2 only (`testfiles/asymmetric_wrap/`) |
| Hardware / remote pepper mixing | yes | no (no device) | no |

---

## References

- RFC 2119 / RFC 8174 — requirement keywords
- RFC 4648 — Base64 (§4 standard alphabet, §5 URL-safe alphabet used only by Fernet keys)
- RFC 5869 — HKDF; RFC 5297 — AES-SIV; RFC 8452 — AES-GCM-SIV; RFC 8439 — ChaCha20-Poly1305 and Poly1305
- draft-irtf-cfrg-xchacha-03 — XChaCha20-Poly1305 and HChaCha20
- RFC 9106 — Argon2; RFC 7914 — scrypt; RFC 8018 — PBKDF2; RFC 4880 §6.1 — CRC-24
- Boneh, Corrigan-Gibbs, Schechter — "Balloon Hashing" (Appendix B follows the reference implementation, not the paper's exact variant)
- Skein 1.3 (Threefish); tevador/RandomX v1.1.10
- FIPS 203 (ML-KEM), FIPS 204 (ML-DSA); Fernet specification (github.com/fernet/spec)
- Fernet token format: version byte 0x80, 64-bit timestamp, 128-bit IV, AES-128-CBC, HMAC-SHA256
- Internal: [SECURITY.md](../../SECURITY.md), [HIDDEN_HEADER.md](HIDDEN_HEADER.md), [RECOVERY_SLOTS.md](RECOVERY_SLOTS.md)
