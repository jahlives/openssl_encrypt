# CONFORMANCE_FINDINGS.md — what the production ciphertexts reveal

Companion to `CONFORMANCE_RESULTS.md` (the measurement). This file records **diagnosis**: what
the fixtures say about `/input/FORMAT.md`, about the open items in `AMBIGUITIES.md`, and about
the implementation.

`AMBIGUITIES.md` and `SPEC_REVIEW_HANDOFF.md` are **not** edited. They record what was
concluded from FORMAT.md alone, before any production ciphertext was seen, and that record is
worth more intact than updated. Where a fixture bears on an item there, the finding below cites
the item's id and states what is new — the original entry stands as written.

Findings are numbered F-n and each carries an outcome class from `CONFORMANCE_PLAN.md` §3.3.

---

## Summary

| Id | Subject | Class | Bearing |
|---|---|---|---|
| F-1 | RandomX blocks 2 of 17 vectors; everything else in them is correct | C — implementation dependency | confirms `AMBIGUITIES.md` D-1 |
| F-2 | The corpus does **not** discriminate A-1 (§5.3 buffer growth) | B — spec gap, unresolved | confirms A-1's own prediction |
| F-3 | The corpus does **not** discriminate A-4 (cascade HKDF `info` naming) | B — spec gap, unresolved | confirms A-4's own prediction |
| F-4 | `aes-siv` stored nonce length is 16 in production output | B — spec gap, now resolved for 1.4.x | narrows B-30 / B-31 |
| F-5 | Streaming-cascade diagnostics use labels §13.21 does not use | implementation, cosmetic | affects `README.md`'s diffability claim |
| F-6 | `seq_buffer_policy` is reported as `grow` under the `refuse` default | implementation, cosmetic | reporting only, no key effect |
| F-7 | Hidden-container mode selection and its two error dispositions behave exactly as §3.4 states | — (positive) | validates §3.4 |
| F-8 | The 1.5.x writer emits a structurally different `kdf_config` / `hash_config` | documentation gap in FORMAT.md | new; no existing ambiguity id |
| F-9 | `v14_fernet` is the corpus's only test of the §6/§10 binding rule, and it holds | — (positive) | supports B-29's strict reading |
| F-10 | `encryption_data` is confirmed not to be the cipher selector | — (positive) | validates §4.1 |

Nothing in the corpus contradicted FORMAT.md, and nothing in the corpus revealed an
implementation bug. **No class A finding was made.**

---

## F-1 — RandomX is the sole blocker, and it blocks nothing else

**Class C (implementation dependency). Confirms `AMBIGUITIES.md` D-1.**

`v14_randomx` and `v14_cascade_stream_15x` are the only non-passing vectors, and both fail at
the same point: `kdf_config.randomx.enabled == true`. FORMAT.md §5.7 defines the component as
`h = RandomX(key = seed, …)(input)` with RandomX being tevador/RandomX v1.1.10 — a
JIT-compiled proof-of-work VM with no cgo-free Go implementation. D-1 recorded this before the
fixtures existed; the fixtures neither add nor remove anything from that judgement.

What the fixtures *do* add is the scope of the damage, and it is narrower than "two vectors
fail":

- Everything upstream of the RandomX call is independently derived and correct in both files.
  `cs.randomx` — the §5.2 component salt for the blocked stage — matches §13.6 and §13.21
  exactly, so the routing, the salt construction and every other component are right.
- Supplying only `C.randomx` from FORMAT.md §13 makes both files decrypt to the manifest
  plaintext, and makes all 205 published intermediates reproduce exactly.

So the gap is exactly one hash function, not a pipeline. Per `CONFORMANCE_RESULTS.md` §4 these
remain **blocked, not passing**.

A practical note for anyone who picks this up: §5.7's known-answer,
`RandomX(key=b"test key 000")(b"This is a test")` =
`639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f`, is enough to validate a
binding, and §13.6's single-round light-mode vector is enough to validate the §5.7 wrapper
around it. Both of those are already sufficient; the missing piece is solely the primitive.

---

## F-2 — The corpus does not resolve A-1 (§5.3 step-2 buffer growth)

**Class B. `AMBIGUITIES.md` A-1 remains open, exactly as written.**

A-1 is that §5.3 step 2 says both `buf[0:len(out)] = out` and "the buffer keeps its length",
which are inconsistent when a digest is longer than the buffer, and that the three available
readings give different keys.

`v13_seq_multi` is the corpus's only sequential-path file. Measured: it decrypts identically
under **all three** policies — `refuse`, `grow`, `truncate` — all producing the manifest
plaintext.

That is not a resolution, and it should not be mistaken for one. The reason the three agree is
that the ambiguous branch is **never reached**: the file enables `blake3` with 2 rounds, which
per §5.3 pads the buffer to `max(64, len(init))` = 64 bytes, and every digest in its stage set
fits. The implementation's dual-computation logic confirms this — it emits the
`seq_buffer_ambiguity` diagnostic only when the case is hit, and that diagnostic is absent for
this file.

`AMBIGUITIES.md` A-1 predicted precisely this, about the §13.3 vector that this fixture is:
*"13.3 enables `blake3` so `buf` is 64 bytes and every digest fits."* The production fixture
confirms the prediction. **A-1 is untested by this corpus and remains open.**

A fixture that would settle it needs a sequential file with a long-digest hash stage
(`sha512`, `sha3_512`, `whirlpool`, `blake2b`) and **no** `blake3` stage, over a short
password. None exists here. A-1 notes that FORMAT.md's own §13.16/13.22/13.23 envelope vectors
reach the case but are decryptable either way through the Appendix A.4 cancellation — so even
those would not discriminate. The gap is real and still unexercised by any published artifact.

---

## F-3 — The corpus does not resolve A-4 (cascade HKDF `info` naming)

**Class B. `AMBIGUITIES.md` A-4 remains open, exactly as written.**

A-4 is whether §7.2's `info = b"cascade:key:" || c || prev` uses the literal string from
`cipher_chain` or the canonical registry name it resolves to — undetermined whenever a writer
emits a §11 alias.

Measured on `v14_cascade`: `-cascade-info literal` and `-cascade-info canonical` produce
**byte-identical diagnostics**, including both layer salts and both layer keys, and both
decrypt correctly.

Again, this is agreement by absence of the trigger, not evidence. Both cascade fixtures carry
fully canonical chains:

| Fixture | `cipher_chain` | Contains an alias? |
|---|---|---|
| `v14_cascade` | `["aes-256-gcm", "chacha20-poly1305"]` | no |
| `v14_cascade_stream_15x` | `["aes-256-gcm", "chacha20-poly1305"]` | no |

When no entry is an alias, the literal string *is* the canonical name and the two readings
coincide by definition. `AMBIGUITIES.md` A-4 said exactly this — *"Vector 13.10 and 13.21 only
ever use canonical names, so the spec's own evidence does not settle it"* — and the production
files confirm the writer emits canonical names too.

This is mildly reassuring in practice: a 1.4.x/1.5.x writer appears not to put aliases in
`cipher_chain`, so the ambiguity may be unreachable for files these versions produce. It is not
a specification fix. A reader must still choose, and FORMAT.md still does not say. **A-4 remains
open**, and would be settled only by a fixture whose `cipher_chain` contains e.g. `aes-gcm` or
`aesgcm`.

---

## F-4 — `aes-siv` uses a 16-byte stored nonce in production output

**Class B, newly resolved for 1.4.x writers. Narrows `AMBIGUITIES.md` B-30 and B-31.**

B-31 recorded a conflict in §7.1: the table says the `aes-siv` stored nonce is "16, random and
**not used**", while the prose says "the reference tries 0, then 12, then 16". B-30 recorded
the general policy of resolving legacy nonce lengths by trial decryption.

Measured: `v14_aessiv` authenticates at **16**. The implementation's ordered trial reports
`nonce_len_used = 16`, and the file's payload is 105 bytes against the 101-byte AES-GCM
baseline, consistent with a 16-byte prefix ahead of the SIV blob.

The full corpus picture for the trial-resolved lengths:

| Fixture | Algorithm | `nonce_len_used` |
|---|---|---|
| `v14_aesgcm_min`, `v14_armor`, `v14_balloon`, `v14_hidden_*`, `v14_indep_multi`, `v13_seq_multi` | `aes-gcm` | 12 |
| `v14_aesgcmsiv` | `aes-gcm-siv` | 12 |
| `v14_chacha` | `chacha20-poly1305` | 12 |
| `v14_xchacha` | `xchacha20-poly1305` (format 2) | 24 |
| `v14_aessiv` | `aes-siv` | **16** |
| `v14_threefish512` | `threefish-512` | 32 |
| `v14_threefish1024` | `threefish-1024` | 64 |
| `v14_fernet` | `fernet` | 0 |

Every one is the *first* candidate in the implementation's trial order, so no fixture in this
corpus required a fallback. The trial machinery is therefore confirmed correct but not
stressed: files needing the legacy fallbacks (`aes-gcm` with 16, `xchacha` legacy 12) have no
fixture here, and the `aes-siv` 0 and 12 branches were never taken.

**What is new:** the table's "16" is what a 1.4.x writer actually emits for `aes-siv`. The
prose's three-way trial remains the safe reading for older files, but 16 is the value to expect.
B-31's reconciliation — reading the trial as "how many leading bytes to skip" — is consistent
with the production bytes.

---

## F-5 — Streaming-cascade diagnostics use labels §13.21 does not use

**Implementation finding, cosmetic. No effect on decryption.**

`README.md` states that `--diagnostics` output is *"named to match the intermediate-value tables
of FORMAT.md §13, so a run can be diffed against a published vector line by line."* For the
cascade-over-streaming path that is not quite true.

§13.21 publishes three values under bare names; the implementation emits them correctly but
under a `stream.chunk0.` prefix:

| §13.21 label | Emitted label | Value |
|---|---|---|
| `cascade.layer0.salt` | `stream.chunk0.cascade.layer0.salt` | matches |
| `cascade.layer0.key` | `stream.chunk0.cascade.layer0.key` | matches |
| `cascade.layer1.key` | `stream.chunk0.cascade.layer1.key` | matches |

The values are byte-identical to §13.21; only the labels differ. The prefix is arguably the
better name — it disambiguates per-chunk keys in a multi-chunk file, which §13.21's single-chunk
example cannot show — but it does defeat a naive line-by-line diff against the published table,
which is the stated purpose of the mode.

Either the labels or the README claim should be reconciled. Left unchanged here: this phase is
measurement, the values are right, and renaming diagnostics to match a single-chunk example
would be a worse design for the multi-chunk case. Recorded so the README's claim is not taken
as exact.

---

## F-6 — `seq_buffer_policy` is reported as `grow` when the policy is `refuse`

**Implementation finding, cosmetic. No effect on any derived key.**

Running `v13_seq_multi` with the default `-seq-buffer-growth refuse` emits
`seq_buffer_policy  grow`. That reads as though the tool silently resolved A-1 by picking a
side, which is the opposite of what the default is for.

What actually happens (`internal/kdf/sequential.go`): under `refuse` the derivation runs first
under the `grow` reading; if the ambiguous case was never reached the result is returned
unchanged, and only if it *was* reached is the `truncate` reading computed and compared. The
label is the first run's, not a decision.

The behaviour is right and A-1's stated resolution is honoured. Only the reported label is
misleading — it should say something like `refuse (case not reached)`. Left unchanged for the
same reason as F-5. Anyone reading a diagnostics dump should note that
`seq_buffer_policy: grow` in the absence of a `seq_buffer_ambiguity` line means *the ambiguity
never arose*, not *the ambiguity was resolved as grow*.

---

## F-7 — §3.4 hidden-container mode selection behaves exactly as specified

**Positive finding. Validates §3.4 against production bytes.**

§3.4 selects keyless vs keyed mode "by whether a non-empty second password was given", and
adds that a `header_len` which does not fit the file must be rejected — "(keyed mode: treat as
authentication failure)". That parenthetical distinguishes two error dispositions, and the two
hidden fixtures let both be checked.

| Input | Mode selected | Result | Exit |
|---|---|---|---|
| `v14_hidden_keyed` + correct second password | keyed | decrypts, hash exact | 0 |
| `v14_hidden_keyed` + **wrong** second password | keyed | authentication failure | 2 |
| `v14_hidden_keyed` + **no** second password | keyless (per the selection rule) | malformed: `header_len` does not fit the file | 1 |
| `v14_hidden_keyless` + no second password | keyless | decrypts, hash exact | 0 |
| `v14_hidden_keyless` + a second password | keyed | authentication failure | 2 |

All five match §3.4 exactly, including the asymmetry: keyed-mode length failure is reported as
authentication failure, keyless-mode length failure as malformed input. Both hidden files are
1,261 bytes and indistinguishable from random at the head, so the mode-selection rule really is
the only thing steering this.

One cosmetic note: the keyless-mode error quotes the decrypted-with-the-wrong-key length
(`hidden header length 976370922 does not fit the file`). That number is whitening noise. It is
harmless, and §3.4's "does not fit the file" rejection is what is being reported, but the
figure could mislead someone debugging. A message naming the more likely cause — *a keyed
hidden container needs its second password* — would be more useful. Not changed here.

---

## F-8 — The 1.5.x writer emits a structurally different `derivation_config`, which FORMAT.md does not describe

**Documentation gap in FORMAT.md. New; no existing `AMBIGUITIES.md` id covers it.**

Every 1.4.x fixture writes `hash_config` with all **13** stage entries present (zero-rounds
included) and `kdf_config` with all **5** KDF entries present, each carrying its full parameter
set even when `enabled: false`. For example a disabled scrypt still ships
`{"enabled": false, "n": 16384, "r": 8, "p": 1, "rounds": 0}`.

The single 1.5.x fixture, `v14_cascade_stream_15x`, does not:

| | 1.4.x fixtures | `v14_cascade_stream_15x` (1.5.x) |
|---|---|---|
| `hash_config` entries | 13, always the same 13 | **7**, a different subset |
| `kdf_config` entries | 5 | **3** (`scrypt`, `argon2`, `randomx`) |
| Disabled entry shape | full parameters | `"scrypt": {"enabled": false}` — **parameters omitted entirely** |

This matters for two reasons.

First, it is a real parsing requirement, not a curiosity. A reader that assumes the 1.4.x
shape — that a disabled entry still carries its parameters, or that all 13 hash stages are
present — will fault on a 1.5.x file. FORMAT.md §4 and §5.1 describe the fields but do not
state that entries may be absent or parameter-less, nor that the set of hash stages written is
version-dependent. §4.2 covers "version-specific differences within the normative range" by
`format_version`, but this file declares `format_version: 14` exactly like the 1.4.x files:
**the metadata shape varies by writer version, not by `format_version`**, and nothing in the
metadata announces the writer. §13.21's decoded JSON does show the reduced shape, but as an
example, with no accompanying rule.

Second, it interacts with the AAD. Because §6.1 binds the *literal* header bytes, a reader
cannot normalise these differences away — it must tolerate the shape while preserving the
bytes. The implementation does, which is why this fixture's `aad_len` of 1568 matches §13.21.

Suggested addition to FORMAT.md, in §4 or §5.1: state that any `hash_config` or `kdf_config`
entry may be absent (treated as zero rounds / disabled), that a disabled entry's parameters may
be omitted, and that the written set varies by writer version independently of
`format_version`.

The implementation already handled this — it parses defensively and was not changed — but it
did so by choice rather than because FORMAT.md required it, which is exactly the kind of thing
an independent reimplementation gets wrong.

---

## F-9 — The §6/§10 binding-consistency rule holds on the one fixture that tests it

**Positive finding. Supports `AMBIGUITIES.md` B-29's strict reading.**

B-29 asked how strictly to enforce §6's rule: `aead_binding` true ⇒ `hashes.encrypted_hash`
absent; false or absent ⇒ present. It was taken as a hard rejection, with
`--no-binding-consistency` to relax it.

`v14_fernet` is the only fixture on the other side of that rule — the only one with
`aead_binding` absent, and the only one carrying `hashes.encrypted_hash`
(`44ba83e0ec8ec552804c908523b4234eac83d76969b1257c325fb9306e83c69f`). Every other fixture has
`aead_binding: true` and `"hashes": {}`.

Measured: it decrypts with the rule **enforced** (the default) and also with
`-no-binding-consistency`, identically. Its `encrypted_hash` also verifies against the payload
under the optional §10 check (`-verify-encrypted-hash`, exit 0).

So the production writer's output satisfies the rule in both directions on the one file where
the two directions are distinguishable — 16 files exercising the true branch, 1 the false
branch. That is consistent with the strict reading and gives no reason to relax it. It is not
proof that no valid file violates it; B-29's caution that a hard rejection "makes some
otherwise-decryptable files invalid" stands, and no fixture here tests that case.

---

## F-10 — `encryption_data` is confirmed not to be the cipher selector

**Positive finding. Validates §4.1 against production bytes.**

§4.1 makes `encryption.algorithm` the cipher selector. The fixtures show `encryption_data`
diverging from it often enough that a reader keying off the wrong field would fail loudly —
which is the useful outcome:

| Fixture | `algorithm` | `encryption_data` |
|---|---|---|
| `v14_aesgcmsiv` | `aes-gcm-siv` | `aes-gcm` |
| `v14_aessiv` | `aes-siv` | `aes-gcm` |
| `v14_fernet` | `fernet` | `aes-gcm` |
| `v14_threefish512` | `threefish-512` | `aes-gcm` |
| `v14_threefish1024` | `threefish-1024` | `aes-gcm` |
| `v14_xchacha` | `xchacha20-poly1305` | `chacha20-poly1305` |
| `v14_chacha` | `chacha20-poly1305` | `chacha20-poly1305` |

`encryption_data` appears to track the cipher *family*, not the cipher. It is part of the AAD
bytes either way, so it must be preserved verbatim regardless. §4.1 is unambiguous here and the
fixtures agree with it; recorded because five of seven rows would mis-select under the naive
reading, making this a likely reimplementation trap.

---

## What the corpus could not test

Restating `CONFORMANCE_PLAN.md` §2 in diagnostic terms, so that "15/17" is not read as broader
coverage than it is. No fixture exercises:

- **§8 envelope files** — DEK/KEK unwrap, the slot-set MAC, or any of the four recovery-slot
  types. §13.16 and §13.22–13.23 are paper vectors with no ciphertext here. This is the largest
  unmeasured surface, and the one where the Python `json.dumps` canonicaliser carries real
  weight (a byte-wrong canonicalisation breaks the MAC).
- **§9 PQC** — neither hybrid single-keypair nor recipient mode; §13.24–13.26 have no fixture.
- **§7.3 streaming with a single cipher** — the only streaming fixture is the cascade one, so
  the plain OESC path is measured only in composition.
- **Multi-chunk streaming** — the one streaming fixture has `chunk_count: 1`, so chunk
  sequencing, per-chunk nonce advance and the trailer HMAC over many chunks are untested.
- **Cascade over streaming under the 1.4.x rule, and 1.5.x scheme 1** — only scheme 2 is present.
- **Ten of the thirteen hash stages** — only `sha256`, `blake3` and (in the 1.5.x file)
  `sha3_512` appear. `sha512`, `sha384`, `sha224`, `sha3_256`, `sha3_384`, `sha3_224`,
  `blake2b`, `shake256`, `shake128`, `whirlpool` are unexercised.
- **Legacy versions 3–12 and all of Appendix A** — the oldest fixture is v13. Camellia,
  AES-OCB3 and XChaCha nonce format 1 have no fixture.
- **§5.6 pepper mixing** — no fixture.
- **The §7.1 nonce-length fallbacks** — every fixture authenticated on the first trial
  candidate (F-4).

These match `COVERAGE.md`'s pre-fixture assessment of what external testing would leave
untouched. The corpus is a good breadth test of the v13/v14 symmetric core and a non-test of
everything else.

---

## Recommendations

Directed at FORMAT.md and at whoever extends the fixture corpus. Nothing here is a change to
this implementation.

1. **Document the writer-version metadata shape (F-8).** State in §4 or §5.1 that
   `hash_config`/`kdf_config` entries may be absent or parameter-less and that the written set
   varies by writer version independently of `format_version`. This is the one finding where
   FORMAT.md is genuinely missing a rule a reimplementer needs.
2. **Add a fixture that discriminates A-1 (F-2).** A sequential file with a long-digest hash
   stage, no `blake3` stage, and a short password. Until one exists, A-1 is unresolvable by any
   published artifact — including FORMAT.md's own vectors.
3. **Add a fixture that discriminates A-4 (F-3).** A cascade whose `cipher_chain` contains a
   §11 alias rather than a canonical name.
4. **Prioritise envelope and recovery-slot fixtures.** The largest unmeasured surface, and the
   one most likely to hide a canonicalisation defect, since a byte-wrong `json.dumps` breaks
   the slot-set MAC while leaving ordinary files decryptable.
5. **Record the `aes-siv` stored-nonce length as 16 for 1.4.x writers (F-4)**, keeping the
   three-way trial as the compatibility rule for older files.
6. **Consider a fixture using a hash stage other than sha256/blake3/sha3_512.** Ten stages are
   specified and none of them is exercised by any golden vector, here or in §13.
