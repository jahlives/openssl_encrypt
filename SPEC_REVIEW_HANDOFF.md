# SPEC_REVIEW_HANDOFF.md

**Independent clean-room review of `FORMAT.md`, prepared for the maintainer who owns the
production repository.**

**SPECIFICATION / CONFORMANCE TEST TOOL ONLY — NOT FOR PRODUCTION DECRYPTION**

---

## 0. Provenance and limits of this review

| | |
|---|---|
| **Document reviewed** | `openssl_encrypt — On-Disk Format Specification`, **spec version 1.1 (2026-09-18)** |
| **Reviewer input** | `/input/FORMAT.md` and nothing else |
| **Not consulted** | openssl_encrypt source, repository, commit history, issues, pull requests, SECURITY.md, the fixture corpora referenced by §13, any prior Python/Rust/Go implementation, any online material about the project |
| **Basis of every claim below** | writing a complete independent Go decryptor for the normative range and running it against the values FORMAT.md itself publishes |
| **FORMAT.md was not modified** | confirmed; this review is an artifact, not a patch |

**What this review can and cannot tell you.** I can tell you, precisely, where two competent
implementers reading FORMAT.md would produce different bytes. I cannot tell you which of them
matches your production writer. Wherever the correct historical behaviour is not derivable
from the document, the finding carries the marker:

> REQUIRES MAINTAINER VERIFICATION AGAINST PRODUCTION IMPLEMENTATION / FIXTURES

I have not guessed past that marker anywhere, and I did not go looking for the answer.

### Vocabulary used in the "Implementation status" field

| Value | Meaning |
|---|---|
| **implements one interpretation** | a single reading was chosen; the choice is documented and, where useful, overridable by a flag |
| **tries multiple interpretations** | every candidate ends in an authentication check, so the trial is sound and the winner is reported in diagnostic mode |
| **refuses the path** | returns an explicit unsupported-feature error naming the ambiguity ID; no plaintext is released |
| **lacks a required external primitive** | the format is clear but no usable independent Go implementation exists |

### Vocabulary used in the "Scope" field

- **normative v12–v14** — reachable by files the current writer produces
- **legacy compatibility only** — reachable only by v3–v11 files, or by features the document
  marks `[1.4.x only]` / "no longer written"
- **documentation / evidence only** — the format itself is unambiguous; what is defective is
  the document's own example, matrix or citation

---

## 1. Priority findings

### A-1 — §5.3 step 2: the sequential hash-buffer rule contradicts itself

| | |
|---|---|
| **Severity** | **BLOCKING** |
| **Section** | §5.3 "Step 2: hash stages (`multi_hash_password`)" |
| **Scope** | **normative v12–v14** (v13 with `xor_mode: "sequential"`) *and* legacy (v3–v10) |
| **Implementation status** | **tries multiple interpretations**, then refuses if they disagree |

**Exact wording at issue** (§5.3 step 2, pseudocode block):

```
init = password || salt || (pepper or empty)
if rounds(blake3) > 0:  buf = init padded with zero bytes to max(64, len(init))          (v ≥ 7)
else:                   buf = init
...
    buf[0:len(out)] = out                                  (the buffer keeps its length; bytes beyond len(out) are unchanged)
```

**Why an independent implementation cannot determine one behaviour.** The assignment
`buf[0:len(out)] = out` and the gloss "the buffer keeps its length" are only consistent when
`len(out) <= len(buf)`. When the digest is longer than the buffer, three readings are equally
supported by the text and each yields a different `K`:

1. **grow** — the buffer is extended to `len(out)` (Python `bytearray` slice-assignment
   semantics, which is what the pseudocode's syntax literally denotes);
2. **truncate** — `out` is cut to `len(buf)` (what the parenthetical literally asserts);
3. **replace** — the buffer becomes `out` outright.

`buf` is padded to 64 bytes **only when a `blake3` stage is present**, so the case is reached
by any sequential file whose long-digest stage (`sha512`, `sha3_512`, `blake2b`, `shake256`,
`whirlpool`) runs without `blake3` and whose `password || salt (|| pepper)` is shorter than
the digest.

**This is not hypothetical, and the document's own vectors reach it.** §13.16 / §13.22 /
§13.23 use password `1234` with a 16-byte salt — a 20-byte buffer into which a 32-byte SHA-256
digest is written, 100 times. Those vectors are nevertheless decryptable under *every* reading
because the Appendix A.4 cancellation removes the hash-stage snapshot from `K` entirely. That
is precisely why the defect survived review: the only published vectors that touch it are
blind to it.

**Decision required of the maintainer.** State which of the three readings
`multi_hash_password` actually implements, for `format_version >= 7` and separately for
`<= 6` (Appendix A.5 already fixes the `<= 6` BLAKE3 sub-case as truncation, which is evidence
for but not proof of reading 2 in general).

> REQUIRES MAINTAINER VERIFICATION AGAINST PRODUCTION IMPLEMENTATION / FIXTURES

**Suggested normative wording** (assuming reading 1, the Python-native one — substitute the
verified behaviour):

> `buf` is a mutable byte buffer. Writing `buf[0:len(out)] = out` follows Python
> slice-assignment semantics: when `len(out) > len(buf)` the buffer **grows** to `len(out)`;
> when `len(out) < len(buf)` the bytes from `len(out)` onward are left unchanged and the
> buffer keeps its original length. The chained value `password'` is the whole buffer at its
> then-current length. (For `format_version <= 6`, Appendix A.5 overrides this for BLAKE3.)

**Fixture that would resolve it.** One v13 file with `xor_mode: "sequential"`, a short
password (≤ 8 characters), `hash_config` containing **only** `sha512` (or `sha3_512`) with
`rounds: 2`, and **no** KDF stage, publishing `acc0`, `acc.sha512` and `K`. Because
`len(out)=64 > len(buf)` and v13 does not apply the A.4 cancellation, the three readings give
three different `K` values, so a single vector is decisive.

**What my implementation does.** `Sequential()` computes the derivation under both the grow
and truncate readings whenever the case is reached. If the two agree on `K` — as they do for
§13.16 — it proceeds and records `seq_buffer_ambiguity: reached but immaterial`. If they
disagree it refuses with an error citing A-1; `--seq-buffer-growth=grow|truncate` pins one for
conformance testing. Refusing unconditionally was my original design and had to be abandoned,
because it would have made three of FORMAT.md's own vectors undecryptable for no reason.

---

### A-2 — §5.5: the sequential/no-KDF branch hands a 44-character Base64 string to a 32-byte cipher

| | |
|---|---|
| **Severity** | **BLOCKING** |
| **Section** | §5.5 "Sequential path", the `if not key_stretch` branch |
| **Scope** | **normative v12–v14** (v13 sequential) *and* legacy (v8–v10) |
| **Implementation status** | **refuses the path** |

**Exact wording at issue:**

```
if not key_stretch:                          (no KDF ran, hash rounds or not)
    aes-gcm, camellia, chacha20-poly1305:   key = SHA256(K)
    aes-siv:                                key = SHA512(K)
    everything else, including fernet:      key = standard_b64( SHA256(K) )              (NOT the URL-safe alphabet)
```

**Why an independent implementation cannot determine one behaviour.**
`standard_b64(SHA256(K))` is 44 ASCII bytes. That is exactly right for `fernet`, whose key
*is* the 44-byte text (§7.1.2). But the catch-all "everything else" also selects:

- `xchacha20-poly1305`, `aes-gcm-siv`, `aes-ocb3` — each needs a **32-byte** key;
- cascade files — the master key feeds HKDF, but §5.4 fixes `key_length` at 32;
- `threefish-512` / `threefish-1024` — harmless, because the following line re-expands the
  value through HKDF.

For the first two groups the document never says how 44 bytes become a key. At least three
reductions are plausible and all are attested elsewhere in the project's own idiom:
`key[0:32]` of the Base64 **text** (the quirk §9.2 step 5 explicitly blesses as normative),
`base64_decode(key)` (which is just `SHA256(K)` again), or `SHA256(key)`.

**Decision required.** Either state the reduction, or state that the combination cannot occur
because the writer never emits a sequential file with no KDF stage and one of those ciphers.
The second answer is entirely acceptable and is cheaper to verify.

> REQUIRES MAINTAINER VERIFICATION AGAINST PRODUCTION IMPLEMENTATION / FIXTURES

**Suggested normative wording** (two options; pick per the verified behaviour):

> *If the combination is reachable:* "For `xchacha20-poly1305`, `aes-gcm-siv`, `aes-ocb3` and
> cascade files the 44-byte Base64 text is reduced to the cipher key by taking its first
> `key_length` **ASCII characters**, the same historical quirk as §9.2 step 5."
>
> *If it is not reachable:* "A sequential-path file with no KDF stage is only ever written
> with `aes-gcm`, `camellia`, `chacha20-poly1305`, `aes-siv`, `fernet` or `threefish-*`. A
> decryptor encountering any other algorithm on this branch MUST reject the file."

**Fixture that would resolve it.** One v13 `xor_mode: "sequential"` file with
`kdf_config: {}` and `algorithm: "xchacha20-poly1305"`, publishing `K` and the final `key`.
If your writer cannot produce such a file, say so in the spec — that is the resolution.

**What my implementation does.** Returns `errs.Unsupported` citing A-2 for exactly the
affected `(sequential, no KDF, 32-byte-key cipher)` combinations; `fernet`, `aes-gcm`,
`camellia`, `chacha20-poly1305`, `aes-siv` and `threefish-*` all work on that branch and are
covered by §13.4 and §13.16.

---

### A-3 — §7.3: streaming AES-SIV has no determinable S2V input

| | |
|---|---|
| **Severity** | **BLOCKING** |
| **Section** | §7.3 (`nonce_size` rule and the single-cipher chunk line), read against the `aes-siv` row of §7.1 |
| **Scope** | **normative v12–v14** — *if* streaming AES-SIV files are actually written |
| **Implementation status** | **refuses the path** |

**Exact wording at issue.** §7.3:

```
nonce_size     = nonce length of the algorithm (§7.1); ...
    single cipher:  plaintext_i = AEAD-decrypt(key, nonce_i, ciphertext_i, aad_i)   (the chunk stores no nonce)
```

and §7.1's `aes-siv` row:

> `aes-siv` | **64** | 16, random and **not used** (the reference tries 0, then 12, then 16) |
> AES-SIV (RFC 5297) with the 64-byte key; the 16-byte SIV precedes the ciphertext inside the
> library blob; **AAD is passed as a one-element list `[aad]`** | yes

**Why an independent implementation cannot determine one behaviour.** §7.3 says streaming
"supports only AEAD algorithms", and `aes-siv` is an AEAD in this document's taxonomy with a
declared nonce size of 16 — so §7.3 derives a 16-byte `nonce_i` and passes it to
`AEAD-decrypt`. But §7.1 says the AES-SIV nonce is *not used* and that the associated-data
vector is the one-element list `[aad]`, i.e. RFC 5297's nonce slot is left **empty**. In
RFC 5297 the nonce, when present, is the final component of the S2V vector, so the two
readings — `S2V([aad_i])` versus `S2V([aad_i], nonce_i)` — produce different tags and
different plaintexts. Nothing in the document chooses, and unlike the legacy nonce lengths of
§7.1 there is no stated permission to trial-decrypt.

**Decision required.** State whether streaming AES-SIV files exist at all. If they do, state
whether the derived chunk nonce enters the S2V vector.

> REQUIRES MAINTAINER VERIFICATION AGAINST PRODUCTION IMPLEMENTATION / FIXTURES

**Suggested normative wording** (pick one):

> "Streaming files are never written with `aes-siv`; a decryptor MUST reject a streaming file
> whose `algorithm` is `aes-siv`."
>
> — or —
>
> "For `aes-siv` the derived chunk nonce `nonce_i` **is** the RFC 5297 nonce and is appended to
> the associated-data vector, so the S2V input is `[aad_i, nonce_i]`. `nonce_size` is 16."
>
> — or —
>
> "For `aes-siv` the derived `nonce_i` is not used; the S2V input is the one-element list
> `[aad_i]`, as in §7.1."

**Fixture that would resolve it.** One streaming file with `algorithm: "aes-siv"` and a
single chunk, publishing `stream.nonce0`, `stream.aad0` and the chunk ciphertext. A statement
that no such file can be written is an equally good resolution.

**What my implementation does.** Returns `errs.Unsupported` citing A-3 before touching the
chunk. It would have been trivial to try both readings, but §7.3 grants no trial licence here
and I declined to invent one.

---

### A-4 — §7.2 / §11: does the cascade HKDF `info` carry the alias as written, or the canonical id?

| | |
|---|---|
| **Severity** | **BLOCKING** (conditional — only if aliases are ever written into `cipher_chain`) |
| **Section** | §7.2 `derive_layer_keys`, read against §11 "Cascade `cipher_chain` entries (registry names)" |
| **Scope** | **normative v12–v14** (plain cascade, cascade over streaming, and the §8.1 cascade DEK wrap) |
| **Implementation status** | **implements one interpretation** (literal), with `--cascade-info=canonical` available |

**Exact wording at issue.** §7.2:

```
    for i, c in enumerate(chain):
        key_i   = HKDF-hkdf_hash(ikm = master_key, salt = layer_salt, info = b"cascade:key:"   || c || prev, len = key_size(c))
        nonce_i = HKDF-hkdf_hash(ikm = master_key, salt = layer_salt, info = b"cascade:nonce:" || c || prev, len = nonce_size(c))
```

§11:

> `aes-256-gcm` (aliases `aes-gcm`, `aes256-gcm`, `aesgcm`), … **A reader MUST accept the
> aliases.**

**Why an independent implementation cannot determine one behaviour.** `c` is bound by
`for i, c in enumerate(chain)`, so read literally it is the string as it appears in
`cipher_chain` — including an alias. But §11 mandates alias acceptance, which implies a
resolution step, and a reader that resolves before deriving would hash the canonical name.
The two produce different layer keys and therefore different plaintexts. Every §13 cascade
vector (13.10, 13.21) uses canonical names only, so the document's evidence is silent exactly
where it would be decisive.

Note this also propagates into §8.1's cascade DEK unwrap, which reuses `derive_layer_keys`.

**Decision required.** State whether the writer ever emits an alias into `cipher_chain`, and
which string reaches the HKDF `info`.

> REQUIRES MAINTAINER VERIFICATION AGAINST PRODUCTION IMPLEMENTATION / FIXTURES

**Suggested normative wording:**

> "`c` is the cipher identifier **exactly as it appears in `cipher_chain`**, before alias
> resolution. Aliases are resolved only to select the primitive and its key, nonce and tag
> sizes; the HKDF `info` always carries the literal on-disk string. A writer SHOULD emit only
> the canonical registry names."
>
> — or, if resolution happens first —
>
> "`c` is the **canonical registry name** of §11, after alias resolution. A `cipher_chain`
> entry that is an alias is normalised before any key derivation."

**Fixture that would resolve it.** One cascade file whose `cipher_chain` is written with a
non-canonical alias — e.g. `["aesgcm", "chacha20"]` — publishing `cascade.layer0.key` and
`cascade.layer1.key`. If the writer never emits aliases, say so and downgrade §11's MUST to a
read-tolerance note.

**What my implementation does.** Uses the literal chain entry for the HKDF `info` (the
reading the `for i, c in enumerate(chain)` binding supports), resolves the alias only to pick
the primitive and sizes, and emits a diagnostic warning when a chain entry is non-canonical.
`--cascade-info=canonical` selects the other reading so a tester can try both.

---

### A-5 — §2: the canonical JSON is delegated to Python without pinning number rendering

| | |
|---|---|
| **Severity** | **BLOCKING** (conditional — only if a non-integer number ever appears in a canonicalised subtree) |
| **Section** | §2 "Notation", `JSON(obj, sort_keys, separators (",", ":"), ensure_ascii)`; consumed by §6.2, §8.1 and §9.2 |
| **Scope** | **normative v12–v14** (envelope AAD and slot-set MAC are version-agnostic and additive) |
| **Implementation status** | **implements one interpretation** for everything determinable; **refuses** on non-integer numbers |

**Exact wording at issue:**

> `JSON(obj, sort_keys, separators (",", ":"), ensure_ascii)` — the exact serialisation
> produced by Python's `json.dumps` with those arguments: keys sorted, no whitespace,
> non-ASCII characters escaped as `\uXXXX`.

**Why an independent implementation cannot determine one behaviour.** For strings, booleans,
`null`, lists, objects and integers this is fully determined, and I reproduced it byte-exactly
(proved by the §13.16 slot-set MAC verifying). For **floating-point** numbers it is not.
`json.dumps` emits `repr(float)` — shortest round-trip formatting, `1e+30`, `Infinity`, `NaN`
— which no other language reproduces by default, and which the phrase "the exact
serialisation produced by Python's `json.dumps`" silently incorporates. The document never
states that metadata contains only integers, nor what a number written as `1.0` or `1e3` in
the file canonicalises to. Three sections depend on this: the envelope AAD, the slot-set MAC
and the ML-DSA signature transcript — all of them fail-closed integrity checks.

Relatedly, §2 does not say that key sorting is by Unicode code point (it is, for `str`), nor
that the output is UTF-8; both are inferable but unstated.

**Decision required.** State that canonicalised metadata contains only integers (the cheap,
robust answer), or pin the float rendering explicitly.

> REQUIRES MAINTAINER VERIFICATION AGAINST PRODUCTION IMPLEMENTATION / FIXTURES

**Suggested normative wording:**

> "Every JSON number in a canonicalised subtree is an integer; a decryptor MUST reject a
> non-integer number rather than attempt to reproduce Python's float formatting. Integers are
> rendered in decimal with no leading zeros and no `+`. Keys are sorted by Unicode code point
> and the result is encoded as UTF-8."

**Fixture that would resolve it.** None needed if the "integers only" statement is adopted.
If floats are genuinely possible, a vector carrying one — plus its canonical bytes and the
resulting MAC — is required.

**What my implementation does.** `pyjson.Canonical` reproduces `json.dumps(sort_keys=True,
separators=(",",":"), ensure_ascii=True)` byte-for-byte for every determinable type, including
`\uXXXX` escaping, surrogate pairs for astral characters, and the `<`, `>`, `&` characters Go's
`encoding/json` escapes but Python does not. A non-integer number returns
`pyjson.ErrNonIntegerNumber` and the file is refused. §9.2's `ensure_ascii=False` variant is
implemented separately.

---

### A-8 — password and second-password text encoding is never stated

| | |
|---|---|
| **Severity** | **BLOCKING** (for non-ASCII passwords) |
| **Section** | §5.2 step 1, §5.3 step 1–2, §3.4 keyed outer key, §8.2 `passphrase` slot |
| **Scope** | **normative v12–v14** — this is the broadest-reaching finding in the list; it affects every path, every version |
| **Implementation status** | **implements one interpretation** (UTF-8, no normalisation) |

**Exact wording at issue.** §5.2 step 1:

```
v >= 14:   LP(b) = uint32_be(len(b)) || b
           x = SHA256( LP(password) || LP(salt) || LP(pepper or empty) )       (pepper field always present)
```

§3.4:

```
keyed:    m = SHA3-512(DOMAIN_KEYED || salt || second_password)
```

§8.2, `passphrase` row — the one place an encoding *is* named:

> `Argon2id(secret = passphrase (UTF-8), salt, …)`

**Why an independent implementation cannot determine one behaviour.** `password`,
`second_password` and the Balloon "hex text" are concatenated with byte strings throughout §5,
§3.4 and Appendix B, but their text encoding is stated exactly once, for the §8.2 passphrase
slot. For an ASCII password every encoding agrees, which is why every §13 vector passes under
any assumption — all of them use ASCII passwords. For a password containing non-ASCII
characters, UTF-8 versus UTF-16 versus a locale codec give different keys, and Unicode
normalisation (NFC vs NFD) is not mentioned anywhere. A user typing an accented character on
macOS and on Linux can produce different byte strings for the same visible password.

The failure mode is bad: a wrong choice produces a wrong key with no diagnostic other than an
authentication failure, indistinguishable from a wrong password.

**Decision required.** State the encoding (and whether any normalisation is applied) once, in
§2 or §5.1, covering `password`, `second_password`, `passphrase`, the Balloon hex text, and
`kdf_config.hkdf.info`.

> REQUIRES MAINTAINER VERIFICATION AGAINST PRODUCTION IMPLEMENTATION / FIXTURES
> (specifically: whether any Unicode normalisation is applied before encoding)

**Suggested normative wording**, for §2:

> "Wherever this document concatenates a *password*, *second password*, *passphrase* or other
> user-supplied text with byte strings, the text is encoded as **UTF-8** with **no Unicode
> normalisation** applied. The same applies to JSON string values used as key-derivation
> inputs, such as `kdf_config.hkdf.info`."

**Fixture that would resolve it.** One v14 file whose password contains a character with
distinct NFC and NFD forms — `café` (`café` vs `café`) is ideal — publishing
`seed_tlv` and `x`. The published `seed_tlv` alone settles both the encoding and the
normalisation question, because it is the literal pre-image.

**What my implementation does.** UTF-8, no normalisation. Diagnostic mode prints the exact
password byte length and the full `seed_tlv` pre-image so a tester can see immediately which
assumption was made.

---

### B-54 — §5.1's `enabled()` definition says a PBKDF2 stage can never run; §13.4 shows one does

| | |
|---|---|
| **Severity** | **NON-BLOCKING** (a §13 vector settles it — but the two sections contradict each other as written) |
| **Section** | §5.1 (`enabled()`), §5.3 step 3, resolved by §13.4 |
| **Scope** | **normative v12–v14** (v13 sequential) *and* legacy (v8–v10) |
| **Implementation status** | **implements one interpretation** (verified against §13.4) |

**Exact wording at issue.** §5.1:

> `enabled(name) = kdf_config[name].enabled, false if absent`

§5.3 step 3:

> **Step 3: KDF stages**, in this fixed order: `argon2 → balloon → scrypt → hkdf → randomx →
> pbkdf2`, **each only if enabled**.

**Why an independent implementation cannot determine one behaviour.** PBKDF2 entries are
written as `{"rounds": n}` with no `enabled` member — §13.4's `kdf_config` is literally
`{"pbkdf2": {"rounds": 1000}}`, and §13.11's and §13.12's are the same. Under §5.1's
definition `enabled("pbkdf2")` is `false`, so the stage would never run. Yet §13.4 publishes
an `acc.pbkdf2` accumulator snapshot, proving it does run, and §12 discusses 1.5.x refusing
"any sequential-path file … with `pbkdf2` rounds > 0" — describing activation in terms of
*rounds*, not *enabled*. Appendix A.6 adds a third form (a bare boolean meaning exactly one
round).

So §5.1 and §5.3 are in direct conflict, and only the worked vector resolves it. An
implementer who trusted §5.1 would silently skip the stage and derive the wrong key.

**Decision required.** Confirm that PBKDF2 activation is `rounds > 0` (plus the Appendix A.6
boolean form) and that `enabled` is not consulted for it. Confirm whether any *other* KDF
stage can likewise be activated without an explicit `enabled: true`.

**Suggested normative wording**, amending §5.1:

> ```
> enabled(name) = kdf_config[name].enabled, false if absent
>                 — except for `pbkdf2`, which has no `enabled` member: a pbkdf2 stage is
>                   active when pbkdf2_rounds(kdf_config) > 0, where
>                   pbkdf2_rounds = kdf_config.pbkdf2.rounds, or 1 when
>                   kdf_config.pbkdf2 is the boolean true (Appendix A.6), else 0.
> ```
>
> and adding to §5.3 step 3: "each only if enabled (for `pbkdf2`, see the activation rule in
> §5.1)".

**Fixture that would resolve it.** Already resolved by §13.4 — no new fixture needed, only a
text fix. A vector with `{"pbkdf2": true}` (the Appendix A.6 boolean form) would additionally
pin the one-round reading, which is currently prose-only.

**What my implementation does.** Treats PBKDF2 activation as `rounds > 0`, with the boolean
form meaning one round; every other KDF uses §5.1's definition unchanged. Verified against
§13.4's `acc.pbkdf2` and `K`.

---

### B-56 — §13.21's intermediate-value table omits the `sha3_512` component

| | |
|---|---|
| **Severity** | **NON-BLOCKING** |
| **Section** | §13.21 |
| **Scope** | **documentation / evidence only** — the format rule in §5.1/§5.2 is unambiguous |
| **Implementation status** | **implements one interpretation** (treats `sha3_512` as an applied stage, per §5.1) |

**Exact wording at issue.** §13.21's metadata block declares:

```json
"hash_config": { "sha3_512": { "rounds": 10000 }, "blake3": { "rounds": 10000 } }
```

but its intermediate-value table lists only:

```
C0 · cs.blake3 · C.blake3 · cs.argon2 · C.argon2 · cs.randomx · C.randomx · K
```

There is no `cs.sha3_512` / `C.sha3_512` pair. Every other §13 table lists exactly one
`cs.*`/`C.*` pair per enabled stage.

**Why this matters.** §5.1 lists `sha3_512` as one of the eight stages that *do* affect the
key, and §5.2 step 3 says "for each hash stage h with rounds(h) > 0". So the file must have a
`C.sha3_512` component. A reader who took §13.21's table as authoritative about which stages
contribute would build a derivation that skips `sha3_512` and derive the wrong key for every
STANDARD-template file. The omission cannot be caught by arithmetic, because the same vector
also enables RandomX, so `K` is not independently computable by anyone without a RandomX
binding.

This is an evidence defect rather than a format defect, but it is the kind that propagates:
§13.21 is the only published vector for the STANDARD template.

**Decision required.** Add the missing row, or state why the stage does not contribute.

> REQUIRES MAINTAINER VERIFICATION AGAINST PRODUCTION IMPLEMENTATION / FIXTURES
> (only to confirm the omission is editorial and not a real derivation difference)

**Suggested fix.** Insert `cs.sha3_512` and `C.sha3_512` rows into §13.21's table, positioned
as in the other tables (immediately after `C0`, following `hash_config` insertion order).

**Fixture that would resolve it.** A RandomX-free STANDARD-template variant — same
`hash_config` (`sha3_512` + `blake3`, 10000 rounds each) and `argon2`, but **without** the
`randomx` stage — would let any implementer verify `K` end to end. See "Recommended new
vectors" item 12.

**What my implementation does.** Applies `sha3_512` like any other stage per §5.1, and cannot
check §13.21's `K` at all because of the RandomX dependency (D-1).

---

### B-57 — §13.19 / §13.20 are labelled Threefish vectors but publish no ciphertext

| | |
|---|---|
| **Severity** | **NON-BLOCKING** as a specification defect; **the single largest verification gap** in this deliverable |
| **Section** | §13.19, §13.20, and the §13.0 coverage matrix row "Threefish-512 / -1024 (CTR + Poly1305, pure-Python block cipher)" |
| **Scope** | **documentation / evidence only** — §7.1.3's construction is stated completely |
| **Implementation status** | **implements one interpretation**, unverifiable against any external answer |

**Exact wording at issue.** The §13.0 matrix claims:

> Threefish-512 / -1024 (CTR + Poly1305, pure-Python block cipher) | yes | yes | yes (13.19, 13.20)

but §13.19 and §13.20 publish only `salt`, `seed_tlv`, `x`, `cs.sha256`, `C0`, `C.sha256`,
`cs.scrypt`, `C.scrypt`, `K`, `key` and `aad_len`. There is no nonce, no ciphertext, no
Poly1305 tag and no plaintext-to-ciphertext mapping.

**Why an independent implementation cannot validate itself.** Everything those two vectors
publish is *derivation* output, which I reproduce exactly — including the 64-byte and 128-byte
HKDF key expansions, which is a genuinely useful check of §5.5. But none of it touches
§7.1.3. The result is that Threefish-CTR+Poly1305 is the only bulk construction in the
normative range that FORMAT.md does not make testable from its own contents. Compare:

- §5.7 gives a RandomX known-answer value (`RandomX(key = b"test key 000")(b"This is a test")`);
- §13.27 points at draft-irtf-cfrg-xchacha-03's vectors for HChaCha20 and XChaCha20-Poly1305;
- Appendix B specifies Balloon completely enough that §13.5 validates it.

Threefish gets neither. Additionally, §7.1.3 names "Threefish-512/1024 (Skein 1.3)" and the
References section lists "Skein 1.3 (Threefish)" without a URL, document number or block-cipher
test vector — so an implementer must source the rotation constants, word permutation and key
schedule externally and has no way to check they got them right.

I implemented Threefish-512/-1024 from the Skein 1.3 specification and covered it with
round-trip, tweak-sensitivity, key-schedule-shape and permutation-bijectivity tests. Those
prove internal consistency. **They cannot detect a wrong rotation-constant table**, which
would produce a self-consistent but entirely wrong cipher.

**Decision required.** Publish a Threefish vector, and either cite Skein 1.3 properly or
inline a block-cipher known-answer value.

**Suggested fix.** Two parts:

1. Add to §7.1.3 a raw block-cipher known answer, in the style §5.7 already uses for RandomX:
   > "Known-answer: `Threefish-512-encrypt(key = 64 zero bytes, tweak = 16 zero bytes,
   > block = 64 zero bytes)` = `<hex>`; `Threefish-1024-encrypt(key = 128 zero bytes,
   > tweak = 16 zero bytes, block = 128 zero bytes)` = `<hex>`."
2. Correct the §13.0 matrix row: as it stands, the "Golden vector available — yes (13.19,
   13.20)" claim overstates what those sections contain. Either qualify it as
   "derivation only" or make it true by extending the vectors (below).

**Fixture that would resolve it.** Extend §13.19 and §13.20's tables with `nonce`,
`poly_key`, the ciphertext blob and the Poly1305 tag — see "Recommended new vectors" items 1
and 2. These are the highest-value additions in this entire review.

---

## 2. Secondary findings worth folding into the same revision

These are fully written up in `AMBIGUITIES.md`; summarised here so the maintainer has one
list. Status vocabulary as in §0.

| ID | Class | Section | One-line issue | Scope | Impl. status |
|---|---|---|---|---|---|
| **A-6** | BLOCKING | §8.1 | Section is titled "mandatory, fail-closed" but its pseudocode skips the slot-set MAC when `dek_slot_count == 0`. Undetermined whether a *present but wrong* MAC must then be rejected. | normative v12–v14 | implements one interpretation (follows the pseudocode; reports that a MAC was present but unchecked) |
| **A-7** | BLOCKING | §3.1 | Armor grammar permits `Key: value` header lines but gives no rule to distinguish them from Base64 body lines. Marked "never written". | documentation / edge | implements one interpretation (OpenPGP rule); rejects genuinely ambiguous blocks rather than mis-parsing |
| **A-9** | BLOCKING | §5.2 | Balloon is the only KDF with a `rounds` field whose iteration behaviour is stated only as "(Appendix B, single instance)" — while §13.5's own metadata carries `rounds: 10`. | normative v12–v14 | implements one interpretation, **verified against §13.5** — decidable from the document |
| **B-55** | NON-BLOCKING | §9.2 step 3 | `SHA256(encapsulated_key)` in the wrap-v3 info string: raw KEM ciphertext or its Base64 text? §9.1's analogous `\|ct=` uses raw bytes (confirmed by §13.24); §9.2 defines nothing. | normative (recipient mode) | tries multiple interpretations (raw first), both authenticated |
| **B-29** | NON-BLOCKING | §6, §10 | The `aead_binding` ⇄ `encrypted_hash` consistency rule is stated as a MUST in two places; unclear whether a violating file must be *rejected* or merely noted. | normative v12–v14 | implements one interpretation (rejects); `--no-binding-consistency` relaxes |
| **B-40** | NON-BLOCKING | §8.1 | "The DEK is … used directly and unchanged as the bulk key (it is 32 bytes)" contradicts an envelope file declaring `aes-siv` or `threefish-*`, which need 64/128 bytes. Not forbidden anywhere. | normative v12–v14 | implements one interpretation (format error naming the contradiction) |
| **D-1** | IMPL-DEP | §5.7 | RandomX has no cgo-free Go implementation. Blocks §13.6 and §13.21 entirely. | normative v12–v14 | lacks a required external primitive |
| **D-2** | IMPL-DEP | §5.3 | Argon2d (`type: 0` on the sequential path) is absent from `golang.org/x/crypto/argon2`. | legacy compatibility only | lacks a required external primitive |
| **D-3** | IMPL-DEP | §9.1, §11 | HQC-128/192/256 has no independent Go implementation. | normative (PQC hybrid) | lacks a required external primitive |
| **D-6** | IMPL-DEP | §7.1 | Worth recording for other implementers: the obvious Go library for AES-GCM-SIV and AES-SIV (`github.com/secure-io/siv-go`) **segfaults under Go 1.25** — its own test suite crashes. Not a spec defect. | — | replaced with `ericlagergren/siv` + `jacobsa/crypto/siv`, each pinned by an RFC known-answer test |

One editorial note, not a defect: §3.2 names the same predicate three ways —
`looks_like_standard` in the definition, `looks_standard` at the call site, and
`looks_like_legacy` in the surrounding prose.

---

## 3. Recommended new vectors

The smallest fixture set that would materially improve independent conformance testing,
ordered by value per unit of maintainer effort. Each entry states what it decides.

For all of them the useful form is the one §13 already uses: the file committed to the
repository, the password, the decoded metadata, and a table of intermediate values. The
addition that would help most across the board is **publishing `metadata_b64` (or the full
metadata JSON including the fields currently omitted "for brevity")** for every vector — see
the note after the table.

| # | Vector | Decides / validates | Priority |
|---|---|---|---|
| 1 | **Threefish-512 production ciphertext** — extend §13.19 with `nonce` (32 B), `poly_key`, the ciphertext blob and the Poly1305 tag | B-57. The only way an independent implementer can validate the Threefish-512 block function, the CTR counter layout (`counter[block-16:block-8] = uint64_le(i)`), the `0xFF` domain-separator block and the Poly1305 framing. | **highest** |
| 2 | **Threefish-1024 production ciphertext** — same extension to §13.20 | B-57 for the 128-byte key and 128-byte block, including the `nonce \|\| 0xFF` padding when the nonce is 64 bytes. Distinct code path from #1 (different rotation table, permutation and round count). | **highest** |
| 3 | **Streaming AES-SIV**, single chunk, if such files are written at all | A-3. Publishing `stream.nonce0`, `stream.aad0` and the chunk ciphertext settles whether the derived nonce enters S2V. *A statement that the writer never produces such a file resolves A-3 equally well and costs nothing.* | **high** |
| 4 | **v13 sequential, no KDF stage** — short password, `hash_config` with only `sha512` (or `sha3_512`) at `rounds: 2`, `kdf_config: {}`, algorithm `xchacha20-poly1305`; publish `acc0`, `acc.sha512`, `K`, `key` | **A-1 and A-2 in one file.** The long digest into a short buffer decides A-1 (v13 has no A.4 cancellation to mask it), and the 32-byte-key cipher on the unstretched branch decides A-2. The single most efficient vector in this list. | **high** |
| 5 | **v10 sequential, no KDF stage** — same shape at v10 | A-1 again under the Appendix A.4 cancellation, confirming the interaction is understood, and exercising the legacy branch of §5.5. | medium |
| 6 | **Cascade with an alias in `cipher_chain`** — e.g. `["aesgcm", "chacha20"]`; publish `cascade.layer0.key` / `layer1.key` | A-4. If the writer never emits aliases, a note in §11 saying so resolves it instead. | **high** |
| 7 | **PQC recipient mode at the current `wrap_version`** (§9.2) — with the recipient's `key_id`, private key and the sender's ML-DSA-65 public key | The whole of §9.2, which §13.0 admits is untested ("no (needs identities)") and for which only a `wrap_version 2` fixture exists. Also settles **B-55** (whether the `\|ct=` digest covers the raw KEM ciphertext or its Base64 text) and pins the `ensure_ascii=False` signature canonicalisation — the only place in the document using that variant. | **high** |
| 8 | **PQC recovery slot** (§8.2 `pqc` row) | The one recovery-slot type with no vector and no clean-room coverage. Validates the `openssl_encrypt.envelope.pqc-recipient-kek.v1` HKDF and the slot's `kem_algorithm` / `encapsulated_key` handling. | medium |
| 9 | **Shamir recovery slot** (1.5.x) | §8.2 defers the share format and reconstruction entirely out of band, so the row is currently unimplementable by anyone. Either publish the share format or state explicitly that third-party unlock is out of scope. | medium |
| 10 | **XChaCha nonce format 1** — a legacy file with `xchacha_nonce_format` absent and a 24-byte stored nonce | §7.1.1's format-1 construction, including the `n12 = HKDF-SHA256(key, nonce[0:16], nonce[16:24], 12)` step. §13.0 marks it "no" for clean-room testing and points only at a `testfiles/` directory. Also exercises the 12-byte legacy sub-case. | medium |
| 11 | **Cascade over streaming, 1.4.x rule** (`cascade_nonce_scheme` absent) | The `cascade_salt \|\| nonce_i` rule, which §13.0 marks "Clean-room tested: no". This is the scheme a decryptor must try *first*, so getting it wrong is costly. | medium |
| 12 | **Early 1.5.x scheme 1** (constant `cascade_salt`, `cascade_nonce_scheme` absent) | The third per-chunk cascade salt rule, currently untestable. Also confirms the trial order (1.4.x first, then scheme 1) is sufficient to disambiguate the two schemes that share an absent field. | medium |
| 13 | **STANDARD template without RandomX** — `sha3_512` + `blake3` + `argon2`, no `randomx` | **B-56.** Makes the STANDARD-template derivation verifiable by any implementer, and supplies the missing `C.sha3_512` evidence. Currently §13.21 is the only STANDARD-template vector and is gated behind a primitive with no independent Go implementation (D-1). | **high** |
| 14 | **Non-ASCII password**, ideally one with distinct NFC and NFD forms (`café`) | **A-8.** The published `seed_tlv` is the literal pre-image, so one vector settles both the encoding and the normalisation question for every path in the document. | **high** |
| 15 | **A file using `sha512`, `sha3_256`, `blake2b` or `shake256` rounds** | Four of the eight applied hash stages have no vector at all (§13.0 admits this: "same construction, no vectors"). `blake2b` and `shake256` are the risky ones — both have bespoke round-key rules in §5.3 that nothing currently checks. | medium |
| 16 | **Envelope file with `dek_slot_count: 0` and a `dek_slots_mac`** | **A-6.** Decides whether a present-but-unchecked MAC must be rejected. | low |

**Cross-cutting recommendation.** Every §13 metadata listing currently says "`encrypted_at`,
zero-round hash stages and disabled KDF entries omitted for brevity — the file itself contains
them and they are part of the AAD bytes". That omission means the §13 JSON blocks **cannot**
be used to reconstruct the AAD, so most vectors validate the derivation but not the bulk
layer. §13.11 is the sole exception, because it publishes `stream.aad0` in full — and that one
exception let me rebuild a real file byte for byte and decrypt it end to end. Publishing
`metadata_b64` (or an unabridged metadata JSON) for every vector would extend that capability
to all of them, at essentially no cost. I would rank this above several of the individual
fixtures above.

---

## 4. Clean-room implementation status

### What was implemented

A complete independent Go decryptor, 6,255 non-test lines across 18 packages, one package per
specification area, each naming the sections it implements.

- **Containers** — ASCII armor with CRC-24 (§3.1); the `looks_like_standard` classifier
  (§3.2); the standard container with its literal `metadata_b64` region preserved for §6.1
  (§3.3); the hidden profile-1 container in both keyless and keyed modes, including the
  SHA3-512 ×100 000 / Argon2id ×5 / scrypt / HKDF outer-key ladder (§3.4).
- **Metadata** — order-preserving parser (§5.3 depends on `hash_config` insertion order), the
  v3 flat → v4 nested normalisation (Appendix A.1), the identifier registry with alias
  acceptance (§11), and the `aead_binding` ⇄ `encrypted_hash` consistency rule (§6, §10).
- **Key derivation** — the full §5: routing (§5.1), independent-XOR with the v14 TLV seed and
  per-component salts (§5.2), the sequential chain with its XOR accumulator (§5.3), key
  lengths (§5.4), both final-transform tables (§5.5), pepper mixing (§5.6), Balloon and
  BalloonM including the normative `repr(bytes)` salt (Appendix B), and the Appendix A.2–A.7
  legacy variants including the A.4 cancellation and the A.5 BLAKE3 buffer.
- **Bulk layer** — every cipher in the §7.1 table: `aes-gcm`, `aes-gcm-siv`, `aes-siv`,
  `chacha20-poly1305`, `xchacha20-poly1305` in both nonce formats, `fernet`, `aes-ocb3`,
  `camellia`, and Threefish-512/-1024 CTR+Poly1305 with the block cipher implemented in-tree
  from Skein 1.3.
- **Composite layers** — cascade derivation and the reverse layer loop (§7.2); OESC streaming
  with chunk nonces, chunk AAD, the trailer HMAC and all three cascade-over-streaming salt
  schemes (§7.3); envelope DEK unwrap in both plain and cascade forms, the fail-closed
  slot-set MAC, and the `passphrase`, `recovery_code` and `pqc` recovery slots (§8).
- **Post-quantum** — the hybrid single-keypair path with all three data-key derivations and
  the pre-1.4.8 retry (§9.1), and recipient mode including ML-DSA-65 metadata signature
  verification and the v3/v2/v1 password wraps (§9.2).
- **Observability** — a diagnostic sink whose value names mirror the §13 tables, so a run can
  be diffed against a published vector line by line. Secrets are labelled and go to stderr;
  normal execution installs a discard sink that retains and formats nothing.

Quality gates: `gofmt` clean, `go vet` clean, `staticcheck` clean, **127 tests passing**. A
repository-wide static audit enforces no `panic` on input paths, no assertion-based format
validation, no package below `cmd/` naming an output stream, no reading of the fields §7.2
marks informational, and no JSON canonicalisation outside §6.2/§8.1/§9.2.

### What was refused

Every refusal returns an explicit unsupported-feature error citing the finding ID. Nothing is
silently guessed, and no plaintext is released on any of these paths.

| Path | Reason |
|---|---|
| Sequential buffer-growth case where the two readings disagree | A-1 |
| Sequential, no KDF, 32-byte-key cipher | A-2 |
| Streaming AES-SIV | A-3 |
| Non-integer number in a canonicalised subtree | A-5 |
| Shamir recovery slots | share format out of band (§8.2) |
| Whirlpool SHA-512 substitution | fail-closed, as the reference does without its env var (§A.7) |
| Unwrapped embedded PQC private key | the opt-in §9.1 requires |
| Hardware / remote peppers without supplied bytes | obtaining them is out of scope (§5.6) |
| PQC simulation payloads | "not real ciphertexts" (§9.1) |
| RandomX KDF | **lacks a required external primitive** (D-1) |
| Argon2d | **lacks a required external primitive** (D-2) |
| HQC-128/192/256 | **lacks a required external primitive** (D-3) |

### What required ambiguity workarounds

Three, all disclosed in code comments and in `AMBIGUITIES.md`:

1. **A-1 resolved by comparison rather than refusal.** My design said BLOCKING items return an
   error. In practice FORMAT.md's own §13.16/§13.22/§13.23 reach A-1, so `Sequential()` now
   runs both readings and refuses only on genuine disagreement. Applying the design literally
   would have made three of the document's own vectors undecryptable for no reason.
2. **B-55 resolved by an authenticated trial.** §9.2's wrap-v3 `|ct=` digest is tried over the
   raw KEM ciphertext first, then over the Base64 text. Both candidates end in AES-GCM
   authentication, so this is sound; diagnostic mode reports which one succeeded.
3. **A-4 resolved by choosing the literal reading plus a flag.** `--cascade-info=canonical`
   exposes the alternative, and diagnostic mode warns when a chain entry is non-canonical.

Trials that are **not** workarounds, because FORMAT.md prescribes them: the §5.5 pbkdf2
quiet-then-loud variant, the §7.1 legacy nonce lengths, the §7.3 cascade-scheme trial, and the
§9.1 pre-1.4.8 `SHA256(ss)` retry.

### What was independently confirmed byte-for-byte

- **Every derivation intermediate FORMAT.md publishes** — 14 vectors: §13.1, 13.2, 13.3, 13.4,
  13.5, 13.8, 13.9, 13.10, 13.11, 13.12, 13.16, 13.19, 13.20, 13.23. This covers the v14 TLV
  seed, per-component salts, the v12 shared salt, `N()` at key lengths 32/64/128, the
  sequential accumulator, the A.4 cancellation, Balloon, and all five final transforms.
- **§13.21's scheme-2 per-chunk cascade salt and both layer keys**, and §13.10's layer salts
  and keys.
- **§13.11 reconstructed as a whole file.** §13.11 is the only vector publishing the literal
  AEAD associated data, which is exactly the file's `metadata_b64` region. From it plus the
  published chunk nonce, trailer HMAC key and plaintext, I rebuilt the file and got **exactly
  the 930 bytes FORMAT.md states for it**, then decrypted it through the full §1 pipeline with
  the `original_hash` check passing. Four tamper positions and a wrong password all fail
  closed.
- **§13.16 / §13.22 / §13.23 envelope chain end to end** — wrap keys, real AES-GCM DEK
  unwraps, both slot KEKs. The slot-set MAC verifying proves the Python `json.dumps`
  canonicaliser byte-exact, which is the strongest available evidence for §6.2 and §8.1.
- **§13.24–13.26 PQC data-key derivation**, including the v14 transcript-binding `kem_info`
  string and the legacy-retry ordering.
- **Two arithmetic cross-checks from the document's own numbers**: §13.13's
  `header_len` 1128 / `aad_len` 1504 / file size 1261 triple is self-consistent only under the
  §3.4 layout as I implemented it; and the §6.2 reduction of §13.16's metadata lands on
  exactly the stated `aad_len` of 296 once the omitted `encrypted_at` member is accounted for.
- **External standards**: RFC 5869 TC1 and the zero-length-salt default, HChaCha20 from
  draft-irtf-cfrg-xchacha-03 §2.2.1, AES-SIV RFC 5297 A.1, AES-GCM-SIV RFC 8452 C.1/C.2, and
  the CRC-24/OPENPGP initial and check values.

### What still lacks external fixture evidence

Ordered by risk.

1. **Threefish-512/-1024 (§7.1.3)** — implemented from Skein 1.3, covered by round-trip,
   tweak-sensitivity, key-schedule-shape and permutation-bijectivity tests only. A wrong
   rotation-constant table would pass all of them. **This is the largest gap.** (B-57)
2. **Hash stages `sha512`, `sha3_256`, `sha3_512`, `blake2b`, `shake256`, `whirlpool`** — no
   vector anywhere. `blake2b` and `shake256` carry bespoke round-key rules in §5.3 that
   nothing checks.
3. **Recipient mode (§9.2)** — implemented in full but never exercised; needs identity keys.
4. **PQC hybrid end to end** — the data-key derivation is confirmed by §13.24–13.26, but the
   embedded-private-key unwrap, the payload split by KEM ciphertext length and the
   decapsulation itself have never run against a real file.
5. **Cascade below v12** (shared salt, AAD on layer 0 only), **cascade-over-streaming 1.4.x
   and scheme 1**, **XChaCha nonce format 1**, **`aes-ocb3`**, **`camellia`**, and all
   **legacy v3–v11** paths — implemented, never exercised against a real file.
6. **`pqc` recovery slots**, **cascade DEK wrap**, and the **v < 12 streaming trailer HMAC
   key** — implemented from unambiguous text, no vector.
7. Anything gated behind **D-1/D-2/D-3** cannot be tested here at all, regardless of fixtures.

---

## 5. Spec quality metrics

### Current counts

| Classification | Count | IDs |
|---|:-:|---|
| **BLOCKING** | **9** | A-1 … A-9 |
| **NON-BLOCKING** | **57** | B-1 … B-57 |
| **EXTERNAL-STANDARD** | **20** | C-1 … C-20 |
| **IMPLEMENTATION-DEPENDENCY** | **13** | D-1 … D-12, plus D-6b |

"NON-BLOCKING" is large by construction: it includes every place where I had to make a
reading, however obvious, so that the maintainer can see the full surface. Most entries are
notes rather than problems. The BLOCKING list is the one that matters.

### Which BLOCKING issues affect the normative v12–v14 symmetric paths

| ID | Affects normative v12–v14? | Reachability |
|---|:-:|---|
| **A-8** password text encoding | **Yes — all paths, all versions** | Any file whose password contains a non-ASCII character. Broadest blast radius of the nine. |
| **A-1** sequential hash buffer | **Yes** | v13 with `xor_mode: "sequential"`; also v8–v10. Demonstrably reached by §13.16/13.22/13.23. |
| **A-2** sequential/no-KDF finalisation | **Yes** | v13 sequential with no KDF stage and a 32-byte-key cipher. |
| **A-4** cascade HKDF info naming | **Yes, conditionally** | Any v12–v14 cascade file — plain, over streaming, or the §8.1 DEK wrap — whose `cipher_chain` contains an alias. Unreachable if the writer only ever emits canonical names. |
| **A-5** canonical JSON floats | **Yes, conditionally** | Envelope AAD, slot-set MAC and §9.2 signature; envelope fields are additive and version-agnostic. Unreachable if metadata numbers are always integers. |
| **A-6** slot MAC when `dek_slot_count == 0` | **Yes, conditionally** | Envelope files with a zero slot count and a present `dek_slots_mac`. |
| **A-3** streaming AES-SIV | **Yes, conditionally** | v12/v14 streaming files with `algorithm: "aes-siv"`. Unreachable if such files are never written. |
| **A-9** Balloon `rounds` | **Yes, but decidable** | v11–v14 independent path with an enabled `balloon` KDF and `rounds > 1`. **Resolved from FORMAT.md's own §13.5 vector** — it is BLOCKING only in the sense that the prose alone would not settle it. |
| **A-7** armor header lines | **No** | Armor applies to all versions, but the feature is marked "never written". Documentation / edge case. |

**Summary for triage.** Eight of the nine BLOCKING items touch the normative v12–v14 range;
one (A-7) does not. Of those eight, one (A-9) is already decidable from the document's own
vectors and needs only a clarifying sentence. Four (A-3, A-4, A-5, A-6) are *conditional* —
each becomes a non-issue the moment the maintainer confirms the writer never produces the
triggering file, which for A-3, A-4 and A-5 seems plausible and costs one sentence each. That
leaves **A-1, A-2 and A-8 as the items that require real decisions**, and fixture #4 in §3
above settles the first two together while fixture #14 settles the third.

### Assessment

FORMAT.md is a strong document. Sections 3, 4, 6, 7, 8 and 10 required no guessing whatsoever
— every byte offset, domain string, HKDF `info`, endianness and ordering was stated, and I
confirmed all of them by reproducing published values. The awkward parts to implement were not
ambiguities but faithful quirks the document is careful to mark normative: the Appendix A.4
cancellation, Appendix B's `repr(bytes)` salt, §9.2's "first 32 bytes of the Base64 text", and
the `aes-siv` nonce that is stored but unused. Each was stated clearly enough to reproduce
first time.

The weak point is **§5, and specifically §5's dependence on §13**. §5.2 stands on its own, but
§5.3's buffer rule (A-1), §5.5's Base64-key case (A-2) and the PBKDF2 activation rule (B-54)
are each settled by a worked vector or not at all. A revision that moved those three answers
into the normative text would leave the document self-sufficient — which is, after all, what
its own preamble claims: *"This document is self-contained: it names every byte, every hash
and KDF input, and every default."*
