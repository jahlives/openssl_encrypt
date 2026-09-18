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
Every file below is committed under `openssl_encrypt/unittests/testfiles/format_spec/` (this section's own vectors, 45-byte plaintext `plain.txt`) or `…/testfiles/format_versions/` (the tool's fixture corpus, 57-byte `plaintext.bin`). All were produced by openssl_encrypt 1.4.x and decrypted by an implementation written from this document alone (`openssl_encrypt/docs/examples/cleanroom_decryptor.py`), which also recorded the intermediate values. Byte values are hex; `C.*` are the XOR components of §5.2, `acc.*` the accumulator snapshots of §5.3, `K` the combined value and `key` the final cipher key (for Fernet, the 44-byte Base64 text shown as hex).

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
File: `openssl_encrypt/unittests/testfiles/format_versions/v13_sequential.enc`; password `fixture-corpus-password-2026`; size 898 bytes.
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
File: `openssl_encrypt/unittests/testfiles/format_versions/v14_streaming.enc`; password `fixture-corpus-password-2026`; size 930 bytes.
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
File: `openssl_encrypt/unittests/testfiles/format_versions/v12_streaming.enc`; password `fixture-corpus-password-2026`; size 894 bytes.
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
File: `openssl_encrypt/unittests/testfiles/recovery_slots/passphrase.enc`; password `1234`; size 1421 bytes.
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
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `aca366e6f9c00e7b5061125556a791fd` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f726400000010aca366e6f9c00e7b5061125556a791fd00000000` |
| `x` | `26f5352b7c8e35674b553e5232ae3e5d70027dabc5ad3d9fc22d47380e07d87e` |
| `cs.sha256` | `a113d94307d49acae63a7a9adc9a477f` |
| `C0` | `66979a1eab19e08dd68185ec3cd62d27a9c5c96cb2584064fa0bf40a9f6d8f0d690d5c1ad6991ccc80e2f85300d8197d754468bc936646cd3aa8d0338b243148` |
| `C.sha256` | `3b875aded9e10f835666b0a11b25d673689cdfc75723206bed1033dac25ecafcbb1212b05731c4c86bb8d347c3c1c43f22256450dc53a810c2a7e4a07081daca` |
| `cs.scrypt` | `07825c90c2a553f7463835fb718f4767` |
| `C.scrypt` | `3b4e055f6720c0259b4f7e0da4a86584143de247071cab72a0c0f3d5b2e7687928ad003551e5fb8022757e33df7e76c59b3697531a08b1f0e73025e5d7d01c8d` |
| `K` | `665ec59f15d82f2b1ba84b40835b9ed0d564f4ece267cb7db7db3405efd42d88fab24e9fd04d2384c92f55271c67ab87cc579bbf553d5f2d1f3f11762c75f70f` |
| `key` | `d76d0432100a9be783354b211a7820632772748fa2e1030749df2002feeead3556f6ef6c9b91d7e3909eeffa130776ff10c055c5895d7ac2900d18f3903a99e8` |
| `aad_len` | `1512` |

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
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `1cdae94b9102eda9ee578e6f781f890b` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f7264000000101cdae94b9102eda9ee578e6f781f890b00000000` |
| `x` | `4738b5926cb441621f46afeb2d6aaab24f3e5db0969740c17628ebc364d476bf` |
| `cs.sha256` | `372b91ebf259f81bd5f220142f3d6378` |
| `C0` | `e88cc7a307fa722402fb2a2185c8fa8e38581f1b0c9531790c6733b489493015ca2b2b2b651878f84d8648377b8465a4495ea8a88a7328d4e54864b8b6d8b9123e27593fdd1a6b7f4cadafe1a36f5f62112d8a603c6e39afce99a1739e083b30ea1db0005c282b770ce47cbb926fd70fccf573c40d987821e5d6f99b670bf1e5` |
| `C.sha256` | `24890e330c0f52df6b265790a44a1b19f1ccda50a32805ce8e9818bcabb2e90a698ab12c7f29d8606aa9296447a6781714bcb5e68d71e632c5a42e22bb89d6e5ce2ea015112be5e93bc8c69dab1e0157a0275db68620bc6b76def3d8ae04458cd1458e8c42910e7d75d47b0e65d34dbb73e157e92d9dcb9a849d0ac92eccc316` |
| `cs.scrypt` | `2e4a804cf4de34f6fd1a1ada65c3f92f` |
| `C.scrypt` | `dfa807a0cd830415f846dcb3acf12f2000f7b4fcd2541eeb8d58f484733e280d651ec9d417fa1928f30ee139fc0eed0ae3fc987c3d70bf4e49d2edc8849114c94503302ee46111434d584c4497b07f877fbc106e4e33c7afd4468809e227b255bf940fe47443ddc37c81a7433fc9c14ee4066566798d6cd551f01dd023de8acf` |
| `K` | `13adce30c67624ee919ba1028d73ceb7c96371b77de92a5c0fa7df8c51c5f112c6bf53d30dcbb9b0d421806ac02cf0b9be1e85323a7271a8693ea75289c07b3eb50ac90428509fd53a3d25389fc121b2ceb6c7b8f47d426b6c01daa2d22bcce984cc31686afaf8c905b1a0f6c8755bfa5b12414b5988df6e30bbee826a19b83c` |
| `key` | `5f04274be3e7b80270102bb45812e85b6f535a428e7538d9ede68bb2dd9d9c582f972e7e20b84bdb6618e7187faead6ae83c98ff2dc9c10f0e6491ce807c4b19c9e39a912c951920c3781854bef4dcd2da83a5890187b903e7a1fbd52a36cd46cee4d47ab440ba4c5fe1fecdc6239a206ca838004c21f2ad0859c3df3500fe63` |
| `aad_len` | `1516` |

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
Intermediate values (hex):

| value | bytes |
|---|---|
| `salt` | `e91b284356befa40ef9cfb1598f3b0af` |
| `seed_tlv` | `00000014737065632d766563746f722d70617373776f726400000010e91b284356befa40ef9cfb1598f3b0af00000000` |
| `x` | `b4d79d31edb7e9b4852e74674dd62c50c149457ed793ded8050c4ae1c0bc87ce` |
| `C0` | `b4d79d31edb7e9b4852e74674dd62c50c149457ed793ded8050c4ae1c0bc87ce` |
| `cs.blake3` | `716a267bcb1a8d9dbb6db7fbf2bf5f5a` |
| `C.blake3` | `10752b668e3189faea761e86ce054aaf2be22ec58b4e93f64fb79b1ed4214547` |
| `cs.argon2` | `5348b70c4ed4ea1a420b7cf902b6f410` |
| `C.argon2` | `9b41ba225a295988a7f2ecfa7082d1c755d5e961b737789a6c39b99d4a45cd66` |
| `cs.randomx` | `640ca2e9f135bad66abd26a1f72dbdf4` |
| `C.randomx` | `bb9be961a38c8b7ee096623a72f4333210d2089aac533cd6ae46d0afe24b24ae` |
| `K` | `37d8c7ace74248e27e7f32f26fa8cc98ee0c9128cd92c5c6f12c31889d2c3b6e` |
| `key` | `37d8c7ace74248e27e7f32f26fa8cc98ee0c9128cd92c5c6f12c31889d2c3b6e` |
| `aad_len` | `1568` |
| `stream.nonce0` | `eaf1a613055521db2d73b715` |
| `stream.cascade_scheme` | `1.5.x scheme 2` |
| `cascade.layer0.salt` | `d2bad51afcefe50969db7bb9da209fff9b142bc1fd348f59bd86f03da6525505` |
| `cascade.layer0.key` | `94d8b9186f434804bb76f641945a1e274ecc9774c3fc607a0ddf5af149900ff5` |
| `cascade.layer1.key` | `89f5bdd88c33e8f635b0e1d1364f75cdd8882defce7364069e4a49ce2a71695f` |

Plaintext (45 bytes): `b'The quick brown fox jumps over the lazy dog.\n'`; SHA-256 `b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

### 13.22 envelope file unlocked through its passphrase recovery slot (passphrase `golden fixture recovery passphrase`)
File: `openssl_encrypt/unittests/testfiles/recovery_slots/passphrase.enc`; password `(not used)`; size 1421 bytes.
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
Intermediate values (hex):

| value | bytes |
|---|---|
| `slot.kek` | `4b1e0611ae7c8113f20dce679aa6d63d4e011762e59d945aac446f32bd48fda1` |
| `slot.wrap_key` | `e56b79307c6007155975239c5909ddbd51261fb62215691cb619a556f969c6ac` |
| `envelope.dek` | `f1a04a495637da915c2fd3e409784395ff614a49e9f5ef916c36ebff2fc3c2ed` |
| `aad_len` | `296` |

### 13.23 envelope file unlocked through its recovery-code slot (code `AAAAABBBBBCCCCCDDDDDEEEEEFFFFFGGGGGHHHHHIIIIIJJJJJKK`)
File: `openssl_encrypt/unittests/testfiles/recovery_slots/recovery_code.enc`; password `(not used)`; size 1337 bytes.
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
Intermediate values (hex):

| value | bytes |
|---|---|
| `slot.kek` | `0f3850bff267ea2bcb742a8512b7b99149d5112373615c89af79c57df53a8283` |
| `slot.wrap_key` | `61cdf39ec405eed0a6975c190a3b7827a0542a2c9dae4500650fb7c7e730b2cf` |
| `envelope.dek` | `84db87008927b4356c86189f1279d749bdb67f242af8f55622fb3f82ffc7180b` |
| `aad_len` | `296` |

### 13.24 v14 PQC hybrid (ml-kem-768-hybrid, aes-gcm): KEM transcript binding
File: `openssl_encrypt/unittests/testfiles/format_versions/v14_pqc.enc`; password `fixture-corpus-password-2026`; size 8754 bytes.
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
File: `openssl_encrypt/unittests/testfiles/format_versions/v13_pqc_hkdf.enc`; password `fixture-corpus-password-2026`; size 8754 bytes.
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
File: `openssl_encrypt/unittests/testfiles/format_versions/v13_pqc_legacy_kdf.enc`; password `fixture-corpus-password-2026`; size 8754 bytes.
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
- The PQC vectors 13.24–13.26 need liboqs (`oqs`) for ML-KEM decapsulation; the private key is the one embedded in each file.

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
- Files that record `pbkdf2` rounds but derive on the independent path never
  used them (ignore).
- 1.5.x refuses sequential-path files with pbkdf2 rounds > 0.

### A.7 Whirlpool [1.4.x only]

`whirlpool` rounds hash the buffer with Whirlpool (64-byte output). If the
Whirlpool module was missing at encryption time, some releases silently
substituted SHA-512 for the stage; the 1.4.x reference reproduces that only
when the environment variable `OPENSSL_ENCRYPT_ALLOW_WHIRLPOOL_SHA512_FALLBACK=1`
is set and otherwise fails closed. On the independent path Whirlpool is
applied unkeyed like the other stages. 1.5.x cannot read Whirlpool files.

### A.8 Bulk-layer legacy

- XChaCha `xchacha_nonce_format` 1: §7.1.1. Cascade below v12: one shared
  salt for all layers and AAD only on layer 0 (§7.2). AES-OCB3 and Camellia:
  §7.1. Fernet files rely on `hashes.encrypted_hash`.
- Files written before 1.3.0 have no `aead_binding` field and were encrypted
  with no AAD; the field's absence is the only signal, no trial decryption is
  needed.

### A.9 PQC legacy

Kyber ids map to ML-KEM of the same size. KEM key derivation below v12 is
`SHA256(ss)`; v12/v13 files may need the bare-SHA256 retry (§9.1 step 6).
The simulation payload forms are not decryptable in normal operation.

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
| §5.3 sequential | `crypt_core.py`: `generate_key`, `multi_hash_password`, `xor_bytes_secure` |
| §5.6 peppers | `crypt_core.py`: `_combine_peppers`, `_resolve_hsm_slot`, `_unwrap_remote_pepper`; `plugins/hsm/*` |
| §5.7 / App. B | `randomx.py`: `randomx_kdf`, `_generate_seed_hash`; `balloon.py`: `_balloon`, `balloon_m`, `hash_func` |
| §6 AAD | `crypt_core.py`: `decrypt_file` (`aad_for_decrypt`), `is_aead_algorithm`; `envelope.py`: `envelope_aad` |
| §7.1 ciphers | `crypt_core.py`: `decrypt_file` dispatch, `get_nonce_size`, `XChaCha20Poly1305` (format 1), `CamelliaCipher`; `xchacha.py` (format 2); `registry/cipher_registry.py`; `threefish_native/src/threefish_aead.rs` |
| §7.2 cascade | `cascade.py`: `CascadeKeyDerivation.derive_layer_keys`, `CascadeEncryption.decrypt` |
| §7.3 streaming | `streaming.py`: `StreamingDecryptor.decrypt_file`, `derive_chunk_nonce`, `build_chunk_aad`, `_derive_hmac_key`; 1.5.x: `derive_chunk_cascade_salt` |
| §8 envelope | `envelope.py`: `unwrap_dek`, `unwrap_dek_cascade`, `wrapped_dek_aad`; `recovery_slots.py`: `compute_slot_set_mac`, `canonical_slots`, `unlock_*_slot`; `crypt_core.py`: `_enforce_dek_slot_presence` |
| §9.1 PQC hybrid | `pqc.py`: `PQCipher._decrypt_impl`, `_derive_symmetric_key`, `normalize_algorithm_name`; `crypt_core.py`: `decrypt_file` (private-key unwrap, `# DO NOT CHANGE` block) |
| §9.2 recipient | `crypt_core.py`: `decrypt_file_asymmetric`; `asymmetric_core.py`: `PasswordWrapper.unwrap_password`, `_wrap_info_v3`, `MetadataCanonicalizer` |
| §10 hashes | `crypt_core.py`: `calculate_hash`, `decrypt_file` post-decrypt check; `streaming.py` hash check |
| §13 vectors | `unittests/testfiles/format_spec/`, `unittests/testfiles/format_versions/`, `unittests/test_format_spec_vectors.py` |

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
