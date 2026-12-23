# HISTORICAL_CONFORMANCE_FINDINGS.md — what the historical corpus reveals

Companion to `HISTORICAL_CONFORMANCE_RESULTS.md` (the measurement). This file records
**diagnosis**: what 1,028 production ciphertexts spanning format versions 3–14 say about
`/input/FORMAT.md`, and in particular about **Appendix A**.

Scope rule, restated: the current-format result (15/17 independent PASS, 2 RandomX-blocked,
205/205 published intermediates) lives in `CONFORMANCE_RESULTS.md` and is **not** merged into
anything here. Nothing in this phase modified `AMBIGUITIES.md`, `SPEC_REVIEW_HANDOFF.md`,
`PRE_VECTOR_STATE.md`, `CONFORMANCE_PLAN.md`, `CONFORMANCE_RESULTS.md` or
`CONFORMANCE_FINDINGS.md`.

Findings are `HF-n`. Each is marked:

- **NEW** — not present in the pre-fixture clean-room review; or
- **exercises `<id>`** — an existing `AMBIGUITIES.md` item, cited without modification; or
- **positive** — the specification correctly predicted production behaviour.

---

## Summary

| Id | Subject | Classification | Status |
|---|---|---|---|
| HF-1 | v9→v14 version ladder decrypts on the frozen build | — | **positive** |
| HF-2 | **A-1 discriminated**: production truncates, never grows | SPEC-AMBIGUITY | exercises A-1 |
| HF-3 | **§7.1.3 CTR counter placement is wrong in FORMAT.md** | LEGACY-RULE-MISSING-FROM-SPEC | **NEW** |
| HF-4 | **A third XChaCha construction exists**, undocumented | LEGACY-RULE-MISSING-FROM-SPEC | **NEW** |
| HF-5 | **Implementation bug**: keyed-hash key zero-extended when `len(buf) < 32` | IMPLEMENTATION-BUG | **NEW** |
| HF-6 | **A-4 discriminated**: production uses the literal alias | SPEC-AMBIGUITY | exercises A-4 |
| HF-7 | `aes-siv` + scrypt/balloon on the sequential path yields a 32-byte key | SPEC-CONTRADICTION | **NEW** |
| HF-8 | `mayo-*` / `cross-*` algorithm ids are absent from the §11 registry | LEGACY-RULE-MISSING-FROM-SPEC | **NEW** |
| HF-9 | v5 Kyber hybrid payload layout does not match §9.1 | LEGACY-RULE-MISSING-FROM-SPEC | **NEW** |
| HF-10 | **A-2 reached** by v3/v4/v5 Kyber files | SPEC-AMBIGUITY | exercises A-2 |
| HF-11 | The `test1_<cipher>` family (v3/v4/v5) has no obtainable credential | MISSING-FIXTURE-INFORMATION | **NEW** |
| HF-12 | RandomX blocks 243 fixtures; D-1 confirmed at scale | UNSUPPORTED-PRIMITIVE | exercises D-1 |
| HF-13 | HQC blocks 19 fixtures | UNSUPPORTED-PRIMITIVE | exercises D-3 |
| HF-14 | A v7 fixture declares `scrypt.enabled=true` with `n=0` | FIXTURE-ANOMALY | **NEW** |
| HF-15 | The XChaCha legacy/v2 comparison is unreachable | UNSUPPORTED-PRIMITIVE | **NEW** |
| HF-16 | `v12/` contains no v12 files | FIXTURE-ANOMALY | **NEW** |

Three items change what a maintainer should do to FORMAT.md: **HF-3**, **HF-4** and **HF-7**.
One is a defect in this implementation: **HF-5**. Two long-open ambiguities are finally
settled by production evidence: **HF-2** (A-1) and **HF-6** (A-4).

---

## HF-1 — The v9→v14 ladder decrypts unchanged on the frozen implementation

**Classification:** — (positive). **Fixtures:** `format_versions/` (10). **Versions:** 9, 11,
12, 13 ×4, 14 ×3. **Sections:** §3.3, §5.2, §5.3, §5.5, §6, §7.1, §7.3, §9.1, §A.2, §A.9.

All ten decrypt to the supplied `plaintext.bin` (57 bytes, SHA-256 `eea74adb…8805fa4`) on the
**frozen** `HISTORICAL_PRE_STATE.md` build, with default policies and no code changes, using
the credential FORMAT.md itself publishes (`fixture-corpus-password-2026`, §13.3/13.11/13.12/
13.24–13.26 `File:` lines).

This covers, in one directory: v9 sequential derivation with §5.3 step 4's `K = p` (no
accumulator), v11 independent-XOR with the shared component salt, v12 streaming with the
shared component salt, v13 in both `xor_mode` routings, v14 default and streaming, and **all
three PQC hybrid variants** — v14 transcript binding, v13 HKDF KEM key, and the v13
bare-SHA256 legacy retry of §A.9.

This is the strongest positive evidence in the phase: Appendix A's routing table, the v11/v12
shared-salt rule and the PQC legacy retry were all reconstructed correctly from the document
alone, and confirmed against production bytes. Evidence level **A — production ciphertext
interoperability**.

---

## HF-2 — A-1 is discriminated: production **truncates**, and never grows

**Classification:** SPEC-AMBIGUITY. **Exercises `AMBIGUITIES.md` A-1** (not modified).
**Fixtures:** 214 across `v12/` (fv 9) and `v5/`. **Sections:** §5.3 step 2.

`AMBIGUITIES.md` A-1 recorded that §5.3 step 2 states both `buf[0:len(out)] = out` and "the
buffer keeps its length; bytes beyond `len(out)` are unchanged", that these are inconsistent
once a digest is longer than the buffer, and that three readings give different keys. The
current-format phase found the case **unreachable** in every published vector
(`CONFORMANCE_FINDINGS.md` F-2).

The historical corpus reaches it, at scale. With password `1234`:

| §5.3 step-2 reading | Result |
|---|---|
| `refuse` (default: compute both, refuse if they differ) | refuses — the readings genuinely differ |
| `grow` (buffer extends to `len(out)`, Python slice-assignment) | **authentication fails, 0 fixtures** |
| `truncate` (buffer keeps its length, digest truncated) | **authenticates, 214 fixtures** |

Worked example, `v12/test_v12_aes-gcm-siv_sha256=2+sha512=2_argon2=2+scrypt=2.txt`:
`refuse` → exit 3; `grow` → exit 2 (authentication failed); `truncate` → exit 0, 12 bytes,
SHA-256 `d2a84f4b…da804a26`, matching the file's own `hashes.original_hash`.

**Production uses reading 2 — the literal parenthetical.** `grow` is wrong. The count of
fixtures decrypting under `grow` but not `truncate` is **zero**.

Why these files reach it and the published vectors do not: they are `format_version` **9**,
where §5.3 step 4 gives `K = p` — the step-2 buffer *is* the derived key, with no accumulator
to mask a difference — and their password is 4 bytes, so `buf = password || salt` is 20 bytes
while `sha512`/`sha3_512`/`blake2b`/`shake256` all produce 64-byte digests.

**Was this derivable before fixture access?** No. `AMBIGUITIES.md` A-1 explicitly declined to
guess and listed all three readings as live. FORMAT.md still does not say which is meant; it
says both. The implementation's default remains `refuse`, and a fixture that needs
`-seq-buffer-growth truncate` is reported as SPEC-AMBIGUITY, **not** as an independent PASS.

**Recommended maintainer action:** delete one of the two contradictory clauses in §5.3 step 2.
On this evidence the surviving text should be "the buffer keeps its length; bytes beyond
`len(out)` are unchanged", and `buf[0:len(out)] = out` should be qualified as applying only
when `len(out) <= len(buf)`.

---

## HF-3 — §7.1.3's CTR counter placement is wrong; it only shows past one block

**Classification:** LEGACY-RULE-MISSING-FROM-SPEC (the rule is stated, and contradicted by
production). **NEW.** **Fixtures:** 24 initially, ~88 in total once combined with HF-4.
**Sections:** §7.1.3, §7.2.

FORMAT.md §7.1.3 states:

```
counter = nonce[16:] padded with zero bytes to one block;  counter[block-16 : block-8] = uint64_le(i) for block i
```

For Threefish-512 (block 64, nonce 32) that puts the counter at `counter[48:56]`. The
implementation followed this literally.

**Observed production behaviour:** the counter is written **immediately after the nonce tail**
— `counter[16:24]` for Threefish-512 — i.e. `counter = nonce[16:] || uint64_le(i) || zeros`.

### How it was isolated

The symptom was 24 `v12/` cascade fixtures failing to authenticate while structurally
identical chains passed. The chains that failed were exactly the 3-layer chains whose
outermost layer is Threefish-512; `["chacha20-poly1305","threefish-512"]` (Threefish at layer 1)
passed, and `[…,"threefish-1024"]` at layer 2 passed.

Payload arithmetic explains why. With a 12-byte plaintext:

| Chain | Threefish layer decrypts | Blocks |
|---|:-:|:-:|
| `[chacha20-poly1305, threefish-512]` | 40 bytes | 1 (< 64) |
| `[xchacha, aes-gcm-siv, threefish-1024]` | 80 bytes | 1 (< 128) |
| `[aes-256-gcm, chacha20-poly1305, threefish-512]` | **68 bytes** | **2** |

Only the failing chains cross a Threefish block boundary. Because §7.1.3 verifies Poly1305
over the *ciphertext* before decrypting, a wrong keystream past block 0 still authenticates
and then yields corrupt plaintext — which the next layer inward rejects.

A direct probe confirmed it exactly: decrypting the Threefish layer and re-deriving layer 1
showed that layer 1's 12-byte nonce and 40-byte ciphertext (bytes 0–51, inside block 0) were
**correct** — layer 0's AES-GCM then authenticated and returned `"Hello World\n"` — while
layer 1's Poly1305 tag, which straddles byte 64, was wrong. Bytes 52–63 matched the block-0
keystream exactly; only bytes 64+ diverged. Solving for the required block-1 keystream and
testing six candidate counter placements produced exactly one match: the counter immediately
after the nonce tail.

### Why it was invisible until now

Every Threefish vector in FORMAT.md §13 (13.19, 13.20) and every current-format fixture has a
45-byte plaintext — **one block**. The bug cannot appear there. This is therefore a defect in
FORMAT.md that affects **current v14 files too**, not only historical ones: any Threefish
payload longer than one block is undecryptable by a reader that follows §7.1.3 as written.

### Scope of the evidence

Confirmed for **Threefish-512** only. No fixture in the corpus has a multi-block
**Threefish-1024** payload (the largest is 80 bytes against a 128-byte block), so the
generalisation `counter[len(nonce)-16 : len(nonce)-8]` is **unverified** for the 1024-bit
variant, where it would put the counter at `[48:56]` rather than §7.1.3's `[112:120]`.

**Implementation behaviour before fixture access:** followed §7.1.3 literally; 24 fixtures
failed. **Initial result: FAIL — preserved.** The observed rule is now available behind
`-fixture-derived-rules`, off by default; files needing it are **not** counted as independent
PASSes.

**Recommended maintainer action:** correct §7.1.3, and state the rule in a way that is
unambiguous for both block sizes. Add a golden vector with a multi-block Threefish payload for
both 512 and 1024.

---

## HF-4 — A third XChaCha construction exists that §7.1.1 does not describe

**Classification:** LEGACY-RULE-MISSING-FROM-SPEC. **NEW.** **Fixtures:** 13 `v12/`
`xchacha20-poly1305` files initially, more in cascades. **Sections:** §7.1.1, §7.1.

§7.1.1 defines exactly two constructions and says the field's absence means format 1:

- **format 2:** `subkey = HChaCha20(key, nonce[0:16])`, `chacha_nonce = 0000 || nonce[16:24]`.
- **format 1:** 24-byte stored nonce → `n12 = HKDF-SHA256(key, salt=nonce[0:16], info=nonce[16:24], 12)`;
  12-byte stored nonce → `n12 = nonce`.

The `v12/` XChaCha fixtures store a **24-byte** nonce and carry **no** `xchacha_nonce_format`
field, so §7.1.1 selects format 1. Both documented constructions fail to authenticate.

An exhaustive probe over plausible constructions (raw key vs HChaCha20 subkey × several nonce
derivations, with and without AAD) found exactly one that works:

```
n12 = nonce[0:12]                       (the stored 24-byte nonce truncated)
plaintext = ChaCha20-Poly1305-decrypt(key, n12, ciphertext, aad)      (the RAW key)
```

No HChaCha20, no HKDF — the 24-byte nonce is simply truncated to 12 and used with the file key
directly. It recovers `"Hello World\n"`, matching the fixture's own `original_hash`.

This resembles §7.1's general truncation note for `chacha20-poly1305` ("12 (16 → first 12
used)"), applied to a 24-byte XChaCha nonce, but §7.1.1 does not mention it and §7.1's table
row for `xchacha20-poly1305` says "24 (legacy 12)", which describes a *stored length*, not a
truncation of a 24-byte nonce.

**Was this derivable before fixture access?** No. It is neither of the two constructions the
specification defines, and the field that would have selected it is absent.

**Implementation behaviour before fixture access:** implemented formats 1 and 2 exactly as
written; these fixtures failed. **Initial result: FAIL — preserved.** The observed construction
is available behind `-fixture-derived-rules` and is tried only after both documented formats
fail. Files needing it are **not** independent PASSes.

**Recommended maintainer action:** document this as XChaCha nonce format 0 (or as an explicit
legacy fallback), state which writer versions emitted it, and add a golden vector.

---

## HF-5 — Implementation bug: the keyed-hash round key was zero-extended

**Classification:** IMPLEMENTATION-BUG. **NEW.** **Fixtures:** 122 in `v12/`. **Sections:**
§5.3 step 2.

**The rule.** §5.3 step 2 specifies the keyed-hash stages as

```
blake2b:   k = SHA256(salt || ascii(i)) if i == 0 else buf[0:32];  out = BLAKE2b(buf, key = k[0:32], digest 64)
shake256:  m = SHA256(salt || ascii(i)) if i == 0 else buf[0:32];  out = SHAKE256(buf || m, 64)
```

**The mistake.** `internal/kdf/stages.go` built the `i ≥ 1` round key as a fresh 32-byte array
copied from `buf`. When `len(buf) < 32` — routine on the sequential path, where
`buf = password || salt` can be 20 bytes — this **zero-extended** the key to 32 bytes.
`buf[0:32]` on a 20-byte buffer is the 20 bytes that exist; it is not a 32-byte value padded
with zeros, and the two produce different digests.

FORMAT.md specifies this uniquely; the implementation did something else. This is squarely an
implementation defect, not a specification gap.

**Symptom.** Every `format_version` 9 fixture whose hash stages included `blake2b` or
`shake256` failed to authenticate — 124 files, across every cipher and both cascade and
single-cipher shapes. Files using `sha256`, `sha512`, `sha3_256`, `sha3_512` or `blake3` were
unaffected: the first four are unkeyed, and a `blake3` stage pads the buffer to at least 64
bytes per §5.3, so its `buf[0:32]` is never short.

**Fix.** `roundKey()` now returns `buf[0:min(32, len(buf))]`. BLAKE2b accepts a short key
directly; BLAKE3's keyed mode needs exactly 32 bytes, which is always available because a
`blake3` stage forces the 64-byte buffer.

**Result.** 122 of the 124 recovered immediately, each producing the 12-byte plaintext whose
SHA-256 matches the fixture's own `original_hash`. The two that did not are `hqc-*-hybrid`
files blocked by HF-13.

**Initial result: FAIL (124 fixtures). Final result after implementation fix: PASS (122);
2 remain UNSUPPORTED-PRIMITIVE.**

**Regression status.** All 127 pre-existing tests still pass; the current-format corpus is
unchanged at 15 PASS / 2 RandomX-blocked / 0 other; `format_versions/` remains 10/10. A
regression test covering a short-buffer `blake2b`/`shake256` derivation is part of the
historical conformance suite.

**Note for the maintainer:** although this was our defect, §5.3 would be clearer if it said
explicitly that `buf[0:32]` may yield fewer than 32 bytes and that the keyed hash takes the
short key as-is. The interaction with HF-2 is what makes it reachable, and an implementer who
resolved A-1 the other way would never have hit it.

---

## HF-6 — A-4 is discriminated: production uses the **literal** chain string

**Classification:** SPEC-AMBIGUITY. **Exercises `AMBIGUITIES.md` A-4** (not modified).
**Fixtures:** `v12/` cascade families with alias chains. **Sections:** §7.2, §11.

A-4 asked whether §7.2's `info = b"cascade:key:" || c || prev` uses the literal string from
`cipher_chain` or the canonical §11 registry name it resolves to, and recorded that no
published vector contained an alias so the spec's own evidence could not settle it
(`CONFORMANCE_FINDINGS.md` F-3 confirmed the same for the current-format corpus).

The historical corpus contains both spellings. Measured `cipher_chain` values include the
**aliases** `aes-gcm`, `aes-gcm-siv` and `aes-siv` — e.g. `["aes-gcm", "xchacha20-poly1305"]`
and `["xchacha20-poly1305", "aes-gcm-siv", "threefish-1024"]` — alongside canonical
`["aes-256-gcm", "chacha20-poly1305"]`. One file even carries the alias in `cipher_chain`
while its own `layer_info[1].cipher` records the canonical `aes-256-gcm-siv`, showing the
writer distinguishes the two.

| Fixture (alias-bearing chain) | `-cascade-info literal` | `-cascade-info canonical` |
|---|---|---|
| `cascade~xchacha20-poly1305~aes-gcm-siv~threefish-1024` | **decrypts**, hash exact | authentication failed |
| `cascade~aes-gcm~xchacha20-poly1305` | **decrypts**, hash exact | authentication failed |

**Production hashes the literal string as written in `cipher_chain`.** That is the reading the
implementation chose as its default, so A-4's "resolution taken" is confirmed correct by
production ciphertext — a positive outcome for the clean-room reasoning, though the
specification text still does not state it.

**Recommended maintainer action:** state in §7.2 that `c` is the chain entry verbatim, and
that alias resolution affects only primitive and size selection.

---

## HF-7 — `aes-siv` with scrypt or Balloon on the sequential path cannot produce a valid key

**Classification:** SPEC-CONTRADICTION. **NEW.** **Fixtures:** 37 (`v12/` 27, `v5/` 10), plus
one `threefish-512` case. **Sections:** §5.3 step 3, §5.4, §5.5.

Three clauses collide:

1. **§5.4** — `aes-siv` has `key_length` **64** ("both paths", no version qualifier).
2. **§5.3 step 3** — `scrypt: … dklen = 32` — "**always 32 bytes, even for 64/128-byte keys**";
   Balloon likewise yields 32.
3. **§5.5**, sequential path, `key_stretch` true — "everything else: `key = K`", with an
   expansion step defined **only** for `threefish-512` / `threefish-1024`.

For a sequential `aes-siv` file whose only KDF stage is scrypt or Balloon, `K` is 32 bytes and
§5.5 passes it through unchanged, so the cipher receives a 32-byte key where §5.4 requires 64.
The implementation refuses: `malformed input (§7.1): aes-siv needs a 64-byte key, got 32`.

The corpus shows the contradiction is specific, not general: `aes-siv` files whose KDF stage is
**argon2** decrypt correctly, because §5.3 gives Argon2 `hash_len = key_length` and `K` is 64
bytes. Only the two KDFs that are pinned to 32 bytes produce the conflict. One
`threefish-512` fixture fails the same way.

**No guess was made.** Unlike HF-3 and HF-4, no candidate repair was searched for, because
FORMAT.md offers no basis to choose between `SHA512(K)` (what the `not key_stretch` branch uses
for `aes-siv`), an HKDF expansion (what Threefish uses), or something else. These 37 fixtures
are reported unresolved.

**Recommended maintainer action:** decide and document which expansion applies when
`len(K) < key_length` on the sequential path, and add a vector for `aes-siv` + scrypt.

---

## HF-8 — `mayo-*` and `cross-*` algorithm ids are not in the §11 registry

**Classification:** LEGACY-RULE-MISSING-FROM-SPEC. **NEW.** **Fixtures:** 40 (`v5/` 36,
`v12/` 4). **Sections:** §11, §5.4, §9.1.

Production files declare `encryption.algorithm` values that FORMAT.md does not list anywhere:
`mayo-1-hybrid`, `mayo-3-hybrid`, `mayo-5-hybrid`, `cross-128-hybrid`, `cross-192-hybrid`,
`cross-256-hybrid`. §11's PQC hybrid list covers only `ml-kem-*`, `hqc-*` and the legacy
`kyber*` ids, and §5.4's key-length table has no row for them.

The implementation refuses with `unsupported: algorithm mayo-3-hybrid (§5.4): not in the
key-length table or the identifier registry` — the correct fail-closed behaviour for an
unknown identifier, but it means 40 production files are unreadable from the specification.

MAYO and CROSS are NIST additional-signature candidates rather than KEMs, so their role in a
"hybrid" encryption id is not inferable either.

**Recommended maintainer action:** either add these ids to §11 and §5.4 with their KEM/key
mapping, or state that they were experimental and are not supported.

---

## HF-9 — The v5 Kyber hybrid payload layout does not match §9.1

**Classification:** LEGACY-RULE-MISSING-FROM-SPEC. **NEW.** **Fixtures:** 36 (`v5/`).
**Sections:** §9.1, §A.9.

`v5/` contains 40 `kyber512/768/1024-hybrid` fixtures and 2 `ml-kem-*` ones. The implementation
rejects them structurally, before any key is used:

```
malformed input (§7.1.3): ciphertext shorter than the authentication tag
malformed input (§9.1): payload shorter than the ML-KEM-512 KEM ciphertext plus a 12-byte nonce
```

So the §9.1 layout — KEM ciphertext, then nonce, then the AEAD blob — does not describe a
`format_version` 5 hybrid file. §A.9 addresses only the KEM **key derivation** below v12
(`SHA256(ss)`) and the id mapping; it says nothing about a different **payload layout** at v5.

By contrast the `format_versions/` PQC fixtures at v13 and v14 decrypt correctly (HF-1), so the
§9.1 layout is right for those versions. The break is specific to the oldest hybrids.

No repair was attempted: the corpus gives no way to infer the v5 layout without guessing.

**Recommended maintainer action:** document the pre-v12 PQC hybrid payload layout in Appendix
A.9, or state that those files are not supported.

---

## HF-10 — A-2 is reached by the v3/v4/v5 Kyber fixtures

**Classification:** SPEC-AMBIGUITY. **Exercises `AMBIGUITIES.md` A-2** (not modified).
**Fixtures:** `v3/test1_kyber512|768|1024.txt` and their v4/v5 counterparts. **Sections:** §5.5.

A-2 records that §5.5's sequential `not key_stretch` branch produces
`standard_b64(SHA256(K))` — 44 ASCII bytes — for "everything else", while these algorithms need
a 32-byte key, and that FORMAT.md never says how 44 becomes 32. The implementation refuses
rather than guessing.

These fixtures reach it: `unsupported: sequential derivation without a KDF stage for
kyber1024-hybrid (§5.5) [AMBIGUITIES.md A-2]`.

**A-2 is reached but not discriminated.** These files are also in the `test1_<cipher>` family
whose credential could not be established (HF-11), so even trying a candidate reduction could
not be validated against a successful authentication. A-2 therefore remains open, with the
added information that it is reachable in real files rather than hypothetical.

---

## HF-11 — The `test1_<cipher>` family has no obtainable credential

**Classification:** MISSING-FIXTURE-INFORMATION. **NEW.** **Fixtures:** 30 (v3 8, v4 11, v5 11,
plus 3 counted under HF-10). **Sections:** n/a.

The corpus ships no manifest, no README and no password file. Three credentials were available
and all were tried: `1234` (supplied for this phase), `fixture-corpus-password-2026` (published
by FORMAT.md §13 for `format_versions/`), and `spec-vector-password` (published for the
current-format corpus).

`1234` is correct for `v12/` and for the `v5/test1_fpNNN_*` files. It is **rejected** by the
`test1_<cipher>.txt` family that appears identically in `v3/`, `v4/` and `v5/`
(`test1_aes-gcm.txt`, `test1_fernet.txt`, `test1_aes-ocb3.txt`, …). No credential was guessed.

**These are not failures of the specification or the implementation**, and the evidence says the
failure is downstream of container handling. `hashes.encrypted_hash` is `SHA256(payload blob)`
and needs no key; for `v3/test1_aes-gcm.txt` the Base64-decoded payload hashes to
`ad4107a3dae801f5c874d917c15c54e351662f77e3b6f45fae922c94f6c08c42`, **exactly** the stored
value. Container split, delimiter position and the pre-v7 Base64 payload layer are therefore all
correct; only the key or the credential is wrong, and they cannot be told apart from an
authentication failure.

Consequence: **AES-OCB3 has no reachable test.** The corpus's only OCB3 fixtures
(`v3/v4/v5 test1_aes-ocb3.txt`) are in this family. §13.0 lists `testfiles/v5/` as the AES-OCB3
golden vector, so the intended evidence exists but cannot be used without its password.

**Recommended maintainer action:** publish the credential for this family, or add it to a
manifest shipped with the corpus.

---

## HF-12 — RandomX blocks 243 fixtures

**Classification:** UNSUPPORTED-PRIMITIVE. **Exercises `AMBIGUITIES.md` D-1** (not modified).
**Fixtures:** 243 — `v12/` 232, `v7/` 5, `xchacha_legacy/` 3, `xchacha_v2/` 3. **Sections:** §5.7.

D-1 recorded before any fixture was seen that RandomX v1.1.10 has no cgo-free Go
implementation. The historical corpus confirms the consequence is large: **23.6% of it** is
unreadable for this reason alone, and unlike the current-format corpus (where FORMAT.md §13.6
and §13.21 publish the component values) no published intermediates exist for these files, so
the injection route used in the current-format phase is unavailable.

Most damagingly, it takes out **all six** XChaCha fixtures and **five of six** v7 fixtures —
see HF-15 and the evidence gaps below.

---

## HF-13 — HQC blocks 19 fixtures

**Classification:** UNSUPPORTED-PRIMITIVE. **Exercises `AMBIGUITIES.md` D-3** (not modified).
**Fixtures:** 19 (`v5/` `hqc-128/192/256-hybrid`, plus 2 in `v12/`). **Sections:** §9.1, §11.

`unsupported: KEM HQC-128 (§9.1) [AMBIGUITIES.md D-3]: no independent Go implementation of HQC
is available`. HQC is in §11's KEM registry, so this is an environment limitation, not a
specification gap.

---

## HF-14 — A v7 fixture declares `scrypt.enabled = true` with `n = 0`

**Classification:** FIXTURE-ANOMALY. **NEW.** **Fixture:**
`v7/test1_fp136_chacha_sha256_sha3512_kdf1_scrypt.txt`. **Sections:** §5.3 step 3.

The file's metadata contains `"scrypt": {"enabled": true, "n": 0, "r": 8, "p": 1, "rounds": 1}`.
§5.3 says scrypt's `n, r, p` are **REQUIRED (no defaults)**, and `n = 0` is not a valid scrypt
cost parameter — it must be a power of two greater than 1. The implementation rejects it:
`malformed input (§5.2): scrypt n must be a power of two greater than 1, got 0`.

Either the writer emitted an invalid parameter, or `n = 0` carries an undocumented meaning such
as "use the built-in default". FORMAT.md provides no basis to choose. The file is blocked by
RandomX as well, so nothing turns on it, but the anomaly is worth a maintainer's attention.

---

## HF-15 — The XChaCha legacy/v2 comparison is unreachable

**Classification:** UNSUPPORTED-PRIMITIVE (consequence of HF-12). **NEW.** **Fixtures:** 6.
**Sections:** §7.1.1, §14 of the phase brief.

`xchacha_legacy/` and `xchacha_v2/` form the corpus's one controlled pair — same three shapes
(one-shot, cascade, streaming), same KDF template, differing only in the nonce-format field.
**All six enable a RandomX KDF stage**, so none reaches the bulk layer and none of the dynamic
evidence the brief asks for (selected format path, derived AEAD nonce length, whether
authentication succeeds on the first interpretation, whether a legacy fallback was needed) can
be obtained.

What can still be recorded is static:

| Fixture | Version | Stored nonce | `xchacha_nonce_format` | §7.1.1 path selected |
|---|:-:|:-:|:-:|---|
| `xchacha_legacy/oneshot_xchacha_legacy.bin` | 10 | 24 | **absent** | format 1 |
| `xchacha_legacy/cascade_xchacha_legacy.bin` | 10 | per layer | absent | format 1 |
| `xchacha_legacy/streaming_xchacha_legacy.bin` | 12 | derived per chunk | absent | format 1 |
| `xchacha_v2/oneshot_xchacha_v2.bin` | 10 | 24 | **2** | format 2 |
| `xchacha_v2/cascade_xchacha_v2.bin` | 10 | per layer | 2 | format 2 |
| `xchacha_v2/streaming_xchacha_v2.bin` | 12 | derived per chunk | 2 | format 2 |

The field's presence/absence does select different paths as §7.1.1 describes, and no fixture
here required an interpretation outside those the specification permits — but that is a
statement about metadata, not about decryption.

Note the tension with HF-4: these `xchacha_legacy/` files declare format 1 by omission, while
the `v12/` XChaCha files, which also omit the field, need the **undocumented** construction.
Whether `xchacha_legacy/` would need format 1 or the HF-4 construction cannot be determined
without RandomX.

**Recommended maintainer action:** provide equivalents of these six fixtures with a
RandomX-free KDF template, so the XChaCha nonce-format rules become independently testable.

---

## HF-16 — `v12/` contains no `format_version` 12 files

**Classification:** FIXTURE-ANOMALY (naming only). **NEW.** **Fixtures:** all 850 in `v12/`.

Every one of the 850 files in the `v12/` directory declares `"format_version": 9`. The
directory name is misleading; it appears to name the *tool* version that generated them rather
than the on-disk format version. Determining version from metadata rather than the path — as
the phase brief requires — was load-bearing here: reading them as v12 would have selected the
independent-XOR path instead of §5.3 sequential, and every one of HF-2, HF-5 and HF-7 would
have been misdiagnosed.

Actual `format_version` 12 files do exist in the corpus, in `format_versions/` and as the
streaming fixture in each xchacha directory.

**Recommended maintainer action:** rename the directory, or add a manifest recording the
on-disk version of each fixture.

---

## Answers to the phase's specific questions

### Do any historical fixtures discriminate the open ambiguities?

| Id | Discriminated? | Outcome |
|---|---|---|
| **A-1** (§5.3 buffer semantics) | **Yes** | Production **truncates**. 214 fixtures authenticate under `truncate`, **0** under `grow`. See HF-2. |
| **A-2** (sequential finalisation with no KDF stage) | Reached, not resolved | The v3/v4/v5 Kyber fixtures hit it, but their credential is unavailable (HF-10, HF-11). |
| **A-4** (alias vs canonical cascade naming) | **Yes** | Production uses the **literal** chain string; the implementation's default was already correct. See HF-6. |
| **A-5** (non-integer JSON numbers) | No | No fixture contains a non-integer number. |
| **B-29** (`aead_binding` ⇄ `encrypted_hash`) | No new evidence | Historical files carry both `original_hash` and `encrypted_hash` consistently with §6/§10. |
| **B-30 / B-31** (legacy nonce-length trials) | Partially | Every fixture authenticated on the first trial candidate; the fallbacks remain unexercised, and HF-4 shows the trial set is incomplete. |
| **D-1** (RandomX) | Confirmed at scale | 243 fixtures, 23.6% of the corpus. See HF-12. |
| **D-3** (HQC) | Confirmed | 19 fixtures. See HF-13. |

### Observed version transitions

- **v3 → v4:** confirmed. v3 uses the flat §A.1 shape — top-level `salt`, `algorithm`,
  `original_hash`, `pbkdf2_iterations`, and a `hash_config` that mixes bare-integer hash rounds
  with KDF sub-objects. v4 introduces `derivation_config`, `kdf_config`, `hashes` and
  `encryption`, and hash rounds become `{"rounds": n}`. Both shapes parse correctly.
- **v4 → v5:** `encryption.encryption_data` appears. Parsed correctly.
- **pre-v7 / v7:** §A.3 and §A.5 could **not** be tested — five of six v7 fixtures are
  RandomX-blocked and the sixth is the `n = 0` anomaly (HF-14).
- **v9:** §5.3 step 4's `K = p` (no accumulator) confirmed by `format_versions/v9_plain.enc`
  and by 850 `v12/` fixtures. This is also what makes A-1 observable (HF-2).
- **v11 / v12:** the shared component salt confirmed by `v11_independent.enc` and
  `v12_streaming.enc`.
- **v12 cascade boundary:** §7.2's `layer_salt = salt if v < 12` and §A.8's "AAD only on
  layer 0" confirmed — the fv-9 cascade fixtures show one shared salt across all layers in
  diagnostics and decrypt only with AAD restricted to layer 0.
- **v13:** both `xor_mode` routings confirmed.
- **§A.4** (sequential-XOR cancellation at v8/v10) — **not reached**: no v8 or v10 symmetric
  fixture exists in the corpus.
- **§A.6** (PBKDF2 legacy forms) — v3 and v4 carry `pbkdf2_iterations: 0` and
  `kdf_config.pbkdf2.rounds: 10000`, but every file containing them is in the credential-less
  family (HF-11), so the PBKDF2 rules were **not** exercised.
- **§A.7** (Whirlpool) — no fixture contains a `whirlpool` stage with non-zero rounds.

### Legacy cipher coverage

| Cipher | Fixtures | Reachable? | Evidence level |
|---|:-:|---|---|
| Fernet | many (v5, v12) | **yes** | A — production ciphertext |
| Threefish-512 / -1024 | many (v12) | **yes**, incl. multi-block via HF-3 | A |
| XChaCha legacy | 13 + 6 | partly — HF-4 construction; the `xchacha_*` dirs blocked | A (for HF-4) |
| AES-GCM legacy nonce sizes | many | yes, all authenticated at 12 | A |
| AES-SIV | many | partly — HF-7 blocks the scrypt/Balloon combinations | A (argon2 cases) |
| **AES-OCB3** | 3 | **no** — credential unavailable (HF-11) | none |
| **Camellia** | **0** | n/a — no fixture exists anywhere in the corpus | none |
