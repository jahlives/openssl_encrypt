# CONFORMANCE_RESULTS.md — measured interoperability against production ciphertexts

Phase: external conformance testing. Corpus: `/conformance/format_spec/`, 17
production-generated fixtures, frozen, not regenerated.

Plan and inventory: `CONFORMANCE_PLAN.md`. Pre-phase freeze: `PRE_VECTOR_STATE.md`.
Diagnosis and what the fixtures say about FORMAT.md: `CONFORMANCE_FINDINGS.md`.

`AMBIGUITIES.md`, `SPEC_REVIEW_HANDOFF.md` and `/input/FORMAT.md` are unmodified; their
SHA-256 values are re-verified in §6 below.

---

## 1. Headline result

| Metric | Result |
|---|---|
| Vectors decrypted to the manifest plaintext, independently, default policies | **15 / 17** |
| Vectors blocked on an unavailable primitive (RandomX, AMBIGUITIES D-1) | **2 / 17** |
| Vectors failing for any other reason | **0 / 17** |
| Wrong-key derivations, wrong plaintexts, silent corruption | **0** |
| FORMAT.md §13 intermediates reproduced from real ciphertext | **205 / 205** |
| Published intermediates that *disagreed* | **0** |

Both blocked vectors decrypt correctly to the manifest plaintext once the single missing
primitive's output — a value published in FORMAT.md §13, not taken from the fixtures — is
supplied. They are still reported as blocked, not as passes (§3).

No expectation was relaxed, no fixture was regenerated or edited, and no vector was
reclassified after the fact.

---

## 2. Primary run

Frozen binary, manifest credentials, default ambiguity policies
(`-seq-buffer-growth refuse`, `-cascade-info literal`, binding consistency enforced):

```sh
oedec -in <fixture> -password-file pw.txt -out out/<name>.bin
# v14_hidden_keyed additionally: -second-password-file pw2.txt
```

Pass = exit 0 **and** output is 45 bytes **and** SHA-256 is
`b47cc0f104b62d4c7c30bcd68fd8e67613e287dc4ad8c310ef10cbadea9c4380`.

| Fixture | Status | Exit | Bytes | SHA-256 | Detail |
|---|---|:-:|:-:|---|---|
| `v13_seq_multi` | **PASS** | 0 | 45 | `b47cc0f1…` | |
| `v14_aesgcm_min` | **PASS** | 0 | 45 | `b47cc0f1…` | |
| `v14_aesgcmsiv` | **PASS** | 0 | 45 | `b47cc0f1…` | |
| `v14_aessiv` | **PASS** | 0 | 45 | `b47cc0f1…` | |
| `v14_armor` | **PASS** | 0 | 45 | `b47cc0f1…` | |
| `v14_balloon` | **PASS** | 0 | 45 | `b47cc0f1…` | |
| `v14_cascade` | **PASS** | 0 | 45 | `b47cc0f1…` | |
| `v14_cascade_stream_15x` | **BLOCKED** | 3 | — | — | `unsupported: RandomX KDF (§5.7) [AMBIGUITIES.md D-1]` |
| `v14_chacha` | **PASS** | 0 | 45 | `b47cc0f1…` | |
| `v14_fernet` | **PASS** | 0 | 45 | `b47cc0f1…` | |
| `v14_hidden_keyed` | **PASS** | 0 | 45 | `b47cc0f1…` | with `second_password` |
| `v14_hidden_keyless` | **PASS** | 0 | 45 | `b47cc0f1…` | |
| `v14_indep_multi` | **PASS** | 0 | 45 | `b47cc0f1…` | |
| `v14_randomx` | **BLOCKED** | 3 | — | — | `unsupported: RandomX KDF (§5.7) [AMBIGUITIES.md D-1]` |
| `v14_threefish1024` | **PASS** | 0 | 45 | `b47cc0f1…` | |
| `v14_threefish512` | **PASS** | 0 | 45 | `b47cc0f1…` | |
| `v14_xchacha` | **PASS** | 0 | 45 | `b47cc0f1…` | |

Exit 3 is the pre-existing "unsupported feature" code, not an authentication failure (2) or
an error (1). The two blocked vectors were declared unsupported *before* the fixtures were
seen: `PRE_VECTOR_STATE.md` §6 lists RandomX as a stub, and `AMBIGUITIES.md` D-1 states the
reason. This is outcome class **C — implementation dependency** under the plan's taxonomy, not
class A (bug) and not class B (spec gap).

### Negative control

A corpus can be made to "pass" by a decryptor that ignores the key. It does not here: every
one of the 17 fixtures fails under the password `spec-vector-password-wrong`, including the
two blocked ones with their RandomX component supplied. All 17 negative cases reject.

---

## 3. Depth: FORMAT.md §13 intermediate agreement

End-to-end plaintext equality shows the pipeline composes. It does not show *which* stage is
right. FORMAT.md §13 publishes per-vector derivation intermediates for all 17 fixtures, so
each stage can be checked separately against the real file.

All 205 hex intermediates published in §13 for these 17 files were extracted mechanically from
`/input/FORMAT.md` and compared against `--diagnostics` output produced from the actual
ciphertexts:

| Outcome | Count |
|---|---|
| Reproduced exactly | **205** |
| Disagreed | **0** |
| Missing | **0** |

Covered value classes: `salt`, `seed_tlv`, `x`, `C0`, `cs.<stage>`, `C.<stage>`, `acc.<stage>`,
`K`, `key`, `aad_len`, `stream.nonce0`, `stream.hmac_key`, `cascade.layer<i>.salt`,
`cascade.layer<i>.key`, and the §3.4 hidden-container `header_len` triple.

Three of the 205 (`cascade.layer0.salt`, `cascade.layer0.key`, `cascade.layer1.key` for
`v14_cascade_stream_15x`) carry the **correct value under a longer label** —
`stream.chunk0.cascade.layer0.salt` rather than §13.21's `cascade.layer0.salt`. That is a
diagnostics-labelling divergence, recorded as finding F-5; the values themselves match.

Two of the 205 — the `C.randomx` values of `v14_randomx` and `v14_cascade_stream_15x` — are the
injected ones, so they are *not* counted as independently derived. Every intermediate *before*
RandomX in those two files, `cs.randomx` included, was derived independently and matched. In
other words the component salt for the blocked stage is provably right; only the hash itself
is unavailable.

---

## 4. The two blocked vectors, isolated

To establish that RandomX is the *only* thing missing — rather than a convenient label over a
deeper problem — each blocked vector was re-run with its RandomX component supplied from
**FORMAT.md §13** (§13.6 and §13.21 respectively). The value comes from the specification, the
one document this implementation may read; it was not extracted from the fixtures, and nothing
else in either pipeline was altered.

| Fixture | Injected component (source) | Result |
|---|---|---|
| `v14_randomx` | `C.randomx` from §13.6 | decrypts to the manifest plaintext, 45 bytes, hash exact |
| `v14_cascade_stream_15x` | `C.randomx` from §13.21 | decrypts to the manifest plaintext, 45 bytes, hash exact |

With the injection, all 205 published intermediates for both files reproduce exactly —
including `K`, `key`, `stream.nonce0`, and the scheme-2 per-layer cascade keys.

**These are not passes and are not counted as passes anywhere in this document.** The tool
refuses to be quiet about it: a run that consumes an injected component prints

```
oedec: WARNING: 1 KDF component(s) were INJECTED, not derived: randomx:<component salt>
oedec: WARNING: this run did not independently derive the key; it is NOT a passing conformance vector.
```

and the regression test asserts that each such vector still *fails* without the injection, so
the facility cannot mask a path the build could otherwise derive.

What this buys diagnostically: `v14_cascade_stream_15x` is the corpus's only test of §7.3
streaming, of cascade-over-streaming, of the 1.5.x `cascade_nonce_scheme: 2` rule, and of the
reduced 1.5.x metadata shape. Without the injection it contributes no evidence at all about any
of them. With it, all four are confirmed against production bytes. That is the difference
between one unmeasured vector and one vector measured everywhere except a single hash function.

---

## 5. Changes made during this phase

Five source files were modified and one test file added. **No format-handling behaviour was
changed**: no parser, no derivation, no cipher, no AAD rule, no policy default differs from the
frozen state. Nothing was changed to make a fixture pass — the 15 passes were already passing
on the frozen binary, before any edit.

| File | Change |
|---|---|
| `internal/kdf/params.go` | Added `InjectedComponents`, `ComponentKey`, `lookupInjected`, `randomXComponent`. Measurement instrumentation; the un-injected path still returns the same unsupported error, now naming the required component salt. |
| `internal/kdf/independent.go` | RandomX case routed through `randomXComponent`. |
| `internal/kdf/sequential.go` | Same, bound to the stage's round-0 salt (no §5.3 fixture exercises this). |
| `internal/decrypt/decrypt.go` | Plumbed `InjectedComponents` / `InjectedUsed` through `Options`. |
| `cmd/oedec/main.go` | Added the repeatable `-inject-kdf-component name:cs_hex:value_hex` flag (accepts `randomx` only) and the two-line stderr warning shown above. |
| `internal/decrypt/conformance_test.go` | **New.** Runs the whole corpus from the manifest, plus the wrong-password negative control. Skips cleanly when `/conformance/format_spec/` is absent. |

Rationale for the one new capability: without it the corpus's only streaming, only
cascade-over-streaming and only 1.5.x vector yields no measurement whatsoever. It is gated
behind an explicit flag, refuses every stage but `randomx`, binds each value to a specific
component salt so it cannot be misapplied to another file, warns loudly on use, and is excluded
from the pass tally by construction.

### Quality gates after the change

| Gate | Before (frozen) | After |
|---|---|---|
| `gofmt -l .` | clean | **clean** |
| `go vet ./...` | clean | **clean** |
| `staticcheck ./...` | clean | **clean** |
| `go test ./...` | 127 pass | **163 pass** (127 pre-existing + 36 new corpus subtests/parents) |

All 127 pre-existing tests still pass, unchanged.

---

## 6. Integrity verification

Frozen inputs and historical review artifacts, re-hashed after the phase. All match
`PRE_VECTOR_STATE.md` §5 exactly:

```text
93e8f0c7344945dd707b0ca5364bef8bee150d81e4f0646ad3d2603902c45a85  /input/FORMAT.md        ✓ unchanged
e0a97bc2a43d7e8c3f82692d4c294f8be89dc2d2f2db35356c72c7357e42321b  AMBIGUITIES.md          ✓ unchanged
c52921e037ba7ea3581bd5be3b10d4faaaeb4a9ef6b9795d18d4fff4e5edd9a8  SPEC_REVIEW_HANDOFF.md  ✓ unchanged
```

Fixture corpus: read-only throughout. No file in `/conformance/format_spec/` was written,
renamed, truncated or regenerated at any point.

Source tree, aggregate SHA-256 of the sorted per-file `sha256sum` manifest:

```text
before: fb53ac594aeb0aaaae58eb0937aaf741fba2e9be2b60b37a16cc35b0d3e82ded  (54 .go files)
after:  ed6b7fafc728c530ad04f73f551fd7ffcdc649b3134bd9455e7247689341534f  (55 .go files)
```

The five modified files and the one added file are exactly those listed in §5; no other `.go`
file differs from its pre-vector hash.

---

## 7. Interoperability assessment

Against this corpus the Go implementation is interoperable with production output on every
path the corpus exercises and that this environment can compute: **15 of 17 vectors decrypt
independently and byte-exactly, 2 of 17 are blocked solely by a third-party primitive with no
Go implementation, and nothing produced a wrong answer.**

Confirmed against production bytes: §3.1 armor and CRC-24, §3.2 detection, §3.3 standard and
§3.4 hidden containers in both keyless and keyed modes, §5.2 independent-XOR and §5.3
sequential derivation, Argon2id / scrypt / HKDF / Balloon components, §5.4 key lengths from 32
to 128 bytes, §5.5 final transforms, §6.1 literal AAD, the §7.1 cipher table (AES-GCM,
AES-GCM-SIV, AES-SIV, ChaCha20-Poly1305, XChaCha20-Poly1305 format 2, Fernet,
Threefish-512/-1024), §7.2 cascade, §7.3 streaming under cascade with 1.5.x scheme 2, §10
hash checks, and the §2 Python-`json.dumps` canonicaliser.

What this corpus cannot speak to is listed in `CONFORMANCE_PLAN.md` §2 "What the corpus does
not cover" — most materially: envelope/DEK files and recovery slots (§8), both PQC modes (§9),
single-cipher streaming (§7.3 alone), multi-chunk streaming, ten of the thirteen hash stages,
and every legacy format version below 13. Those remain specified-but-unmeasured, exactly as
`COVERAGE.md` said before the fixtures arrived.

Detailed diagnosis, and what the fixtures do and do not settle about the open ambiguities, is
in `CONFORMANCE_FINDINGS.md`.
