# HISTORICAL_CONFORMANCE_RESULTS.md — measured historical compatibility

Phase: historical-compatibility conformance of the `oedec` clean-room Go implementation.
Corpus: `/home/claude/workspace/conformance_historical/` — **1,028 production ciphertexts**
spanning format versions **3–14**, frozen and read-only.

Freeze: `HISTORICAL_PRE_STATE.md`. Inventory and method: `HISTORICAL_CONFORMANCE_PLAN.md`.
Diagnosis: `HISTORICAL_CONFORMANCE_FINDINGS.md`.

> **Separation rule.** The current-format result — **15/17 independent PASS, 2 RandomX-blocked,
> 0 other failures, 205/205 published FORMAT.md intermediates matched** — is recorded in
> `CONFORMANCE_RESULTS.md` and is **not** merged into any total in this file. The two corpora
> answer different questions.

---

## 1. Headline

> **Historical compatibility: 192 / 1,028 production ciphertexts independently decrypted from
> FORMAT.md alone on the frozen implementation.** A further 314 decrypt once the §5.3 buffer
> ambiguity is resolved the way production resolves it, and 110 more once two rules that
> FORMAT.md does not describe are supplied from the fixtures. 412 remain undecrypted: 264
> blocked by unavailable primitives, 40 by unregistered algorithm ids, 74 by specification
> defects, 30 for want of a credential, 1 fixture anomaly, 3 by an unresolved ambiguity.

Every one of the **616** fixtures that decrypted produced the **correct** expected plaintext:
606 × the 12-byte legacy plaintext (SHA-256 `d2a84f4b…da804a26`) and 10 × the 57-byte
`plaintext.bin` (SHA-256 `eea74adb…8805fa4`). **Zero fixtures produced a wrong plaintext.**

Each figure means something different, so they are never added together into a single score:

| Tier | Count | What it means |
|---|:-:|---|
| **PASS** | **192** | FORMAT.md plus the independent implementation were sufficient, with the refusing defaults and no code changes. |
| **SPEC-AMBIGUITY (A-1)** | **314** | Additionally needs `-seq-buffer-growth truncate`. FORMAT.md states both readings; the fixtures pick one. Not an independent PASS. |
| **FIXTURE-DERIVED** | **110** | Additionally needs `-fixture-derived-rules` (HF-3, HF-4) — behaviour FORMAT.md does not describe at all. Not an independent PASS. |
| **Not decrypted** | **412** | See §4. |

---

## 2. Totals by outcome class

| Class | Count | Finding |
|---|:-:|---|
| `PASS` (first attempt, frozen build) | **192** | HF-1 |
| `PASS` after implementation-bug fix | **122** *(within the 314/110 tiers)* | HF-5 |
| `SPEC-AMBIGUITY` — A-1, resolved by fixture | **314** | HF-2 |
| `SPEC-AMBIGUITY` — A-2, unresolved | **3** | HF-10 |
| `LEGACY-RULE-MISSING-FROM-SPEC` — decrypts with the fixture-derived rule | **110** | HF-3, HF-4 |
| `LEGACY-RULE-MISSING-FROM-SPEC` — unresolved (v5 PQC layout) | **36** | HF-9 |
| `SPEC-CONTRADICTION` — sequential key length | **38** | HF-7 |
| `UNSUPPORTED-PRIMITIVE` — RandomX | **243** | HF-12 |
| `UNSUPPORTED-PRIMITIVE` — HQC | **21** | HF-13 |
| `UNSUPPORTED-FEATURE` — unregistered algorithm ids | **40** | HF-8 |
| `MISSING-FIXTURE-INFORMATION` — no credential | **30** | HF-11 |
| `FIXTURE-ANOMALY` — `scrypt.n = 0` | **1** | HF-14 |
| **Unresolved FAIL (no explanation)** | **0** | — |

192 + 314 + 110 + 3 + 36 + 38 + 243 + 21 + 40 + 30 + 1 = **1,028**.

The 122 recovered by the implementation-bug fix (HF-5) are counted inside the
SPEC-AMBIGUITY and FIXTURE-DERIVED tiers, because every one of them *also* needs the A-1
truncate reading; none of them becomes a first-attempt PASS.

---

## 3. Results by version and directory

| Directory | On-disk version | Fixtures | PASS | A-1 | Fixture-derived | Not decrypted |
|---|:-:|:-:|:-:|:-:|:-:|:-:|
| `format_versions/` | 9, 11, 12, 13, 14 | 10 | **10** | 0 | 0 | 0 |
| `v12/` | **9** (all) | 850 | 176 | 302 | 106 | 266 |
| `v5/` | 5 | 134 | 6 | 12 | 4 | 112 |
| `v4/` | 4 | 11 | 0 | 0 | 0 | 11 |
| `v3/` | 3 | 11 | 0 | 0 | 0 | 11 |
| `v7/` | 7 | 6 | 0 | 0 | 0 | 6 |
| `xchacha_legacy/` | 10, 10, 12 | 3 | 0 | 0 | 0 | 3 |
| `xchacha_v2/` | 10, 10, 12 | 3 | 0 | 0 | 0 | 3 |
| **Total** | **3–14** | **1,028** | **192** | **314** | **110** | **412** |

`v12/` contains no `format_version` 12 files; all 850 declare version 9 (HF-16). Version was
taken from each file's metadata, never from the directory name.

### Not-decrypted breakdown by directory

| Directory | RandomX | HQC | Unregistered id | Key length | PQC layout | Credential | A-2 | Anomaly |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| `v12/` | 232 | 2 | 4 | 28 | — | — | — | — |
| `v5/` | — | 19 | 36 | 10 | 36 | 11 | — | — |
| `v4/` | — | — | — | — | — | 11 | — | — |
| `v3/` | — | — | — | — | — | 8 | 3 | — |
| `v7/` | 5 | — | — | — | — | — | — | 1 |
| `xchacha_legacy/` | 3 | — | — | — | — | — | — | — |
| `xchacha_v2/` | 3 | — | — | — | — | — | — | — |

---

## 4. Per-fixture results

1,028 rows cannot be tabulated individually. Results are grouped by equivalence class — the
unit that determines the code path — with the finding that explains each group.

`Initial` is the result on the **frozen** `HISTORICAL_PRE_STATE.md` build. `Final` is after the
one implementation fix made in this phase (HF-5). Evidence level **A** means production
ciphertext interoperability.

| Fixture group | Version | FORMAT.md path | Initial | Final | Classification | Ev. | Notes |
|---|:-:|---|---|---|---|:-:|---|
| `format_versions/` all 10 | 9–14 | §3.3, §5.2/§5.3, §5.5, §6, §7.1/§7.3, §9.1, §A.2, §A.9 | **PASS** | PASS | `PASS` | A | HF-1. Credential from FORMAT.md §13. Includes all three PQC hybrid variants. |
| `v12/` single-cipher, sha256/sha512/sha3_*/blake3, argon2 | 9 | §5.3, §5.5, §7.1 | **PASS** | PASS | `PASS` | A | 176 across `v12/`; 6 more in `v5/`. |
| `v12/` + `v5/`, long digest with no blake3 padding | 9, 5 | §5.3 step 2 | **FAIL** (refuses) | **PASS with `truncate`** | `SPEC-AMBIGUITY` | A | HF-2. A-1 discriminated: 314 authenticate under `truncate`, **0** under `grow`. |
| `v12/` with a `blake2b` or `shake256` stage | 9 | §5.3 step 2 | **FAIL** (auth, 124 files) | **PASS (122)** | `IMPLEMENTATION-BUG` → fixed | A | HF-5. Round key was zero-extended when `len(buf) < 32`. 2 remain HQC-blocked. |
| `v12/` 3-layer cascades ending in Threefish-512 | 9 | §7.1.3, §7.2 | **FAIL** (auth, 24 files) | **PASS with `-fixture-derived-rules`** | `LEGACY-RULE-MISSING-FROM-SPEC` | A | HF-3. §7.1.3's CTR counter offset is wrong past block 0. |
| `v12/` XChaCha, 24-byte nonce, no format field | 9 | §7.1.1 | **FAIL** (auth, 13 files) | **PASS with `-fixture-derived-rules`** | `LEGACY-RULE-MISSING-FROM-SPEC` | A | HF-4. Undocumented third construction. |
| `v12/` cascades with §11 aliases in `cipher_chain` | 9 | §7.2, §11 | PASS (literal) | PASS | `SPEC-AMBIGUITY` resolved | A | HF-6. A-4 discriminated toward **literal** — the implementation's existing default. |
| `v12/` + `v5/` `aes-siv`/`threefish-512` with scrypt or Balloon | 9, 5 | §5.3 step 3, §5.4, §5.5 | **FAIL** | FAIL | `SPEC-CONTRADICTION` | — | HF-7. 38 files. Derivation yields 32 bytes where §5.4 demands 64. No guess made. |
| any fixture with `randomx.enabled` | 5–12 | §5.7 | **FAIL** | FAIL | `UNSUPPORTED-PRIMITIVE` | — | HF-12. 243 files, 23.6% of the corpus. D-1. |
| `hqc-*-hybrid` | 5, 9 | §9.1, §11 | **FAIL** | FAIL | `UNSUPPORTED-PRIMITIVE` | — | HF-13. 21 files. D-3. |
| `mayo-*` / `cross-*` hybrids | 5, 9 | §11, §5.4 | **FAIL** | FAIL | `UNSUPPORTED-FEATURE` | — | HF-8. 40 files; ids absent from the registry. |
| `v5/` `kyber*` / `ml-kem-*` hybrids | 5 | §9.1, §A.9 | **FAIL** | FAIL | `LEGACY-RULE-MISSING-FROM-SPEC` | — | HF-9. 36 files; payload layout does not match §9.1. |
| `v3`/`v4`/`v5` `test1_<cipher>.txt` family | 3, 4, 5 | §3.3, §A.1, §5.3 | **FAIL** (auth) | FAIL | `MISSING-FIXTURE-INFORMATION` | — | HF-11. 30 files; no credential obtainable. Container parsing proven correct. |
| `v3` `test1_kyber*.txt` | 3 | §5.5 | **FAIL** | FAIL | `SPEC-AMBIGUITY` (A-2) | — | HF-10. Reached but not discriminated. |
| `v7/test1_fp136_chacha…_scrypt` | 7 | §5.3 step 3 | **FAIL** | FAIL | `FIXTURE-ANOMALY` | — | HF-14. `scrypt.enabled=true` with `n=0`. |

### Preserved first-attempt failures

Recorded before any change, and not rewritten:

```
Initial result: FAIL  — 124 v12 fixtures (blake2b/shake256)      Final result after implementation fix: PASS (122), 2 HQC-blocked
Initial result: FAIL  —  24 v12 fixtures (multi-block Threefish) Final: PASS only with -fixture-derived-rules (HF-3); NOT an independent PASS
Initial result: FAIL  —  13 v12 fixtures (XChaCha)               Final: PASS only with -fixture-derived-rules (HF-4); NOT an independent PASS
Initial result: FAIL  — 314 fixtures (A-1 refusal)               Final: PASS only with -seq-buffer-growth truncate (HF-2); NOT an independent PASS
Initial result: FAIL  —  38 fixtures (aes-siv/threefish key len) Final: FAIL — unresolved (HF-7)
```

---

## 5. Negative controls

Run on **temporary copies**; no fixture was modified. Representatives span v9, v12 streaming,
fv-9 single-cipher, fv-9 cascade and v5, each with every permissive option enabled
(`-fixture-derived-rules -seq-buffer-growth truncate`).

| Control | Fixtures | Result |
|---|:-:|---|
| Unmodified copy, correct credential | 5 | all decrypt (exit 0) — the controls are live |
| **Wrong password** | 5 | all rejected, exit 2, **0 bytes released** |
| **Truncated file** (last 8 bytes removed) | 5 | all rejected, exit 1, **0 bytes released** |
| **Flipped final byte**, correct password | 5 | all rejected (exit 1 or 2), **0 bytes released** |

**No authentication failure released plaintext in any of the 15 negative cases.** Historical
compatibility did not weaken fail-closed behaviour.

---

## 6. Changes made during this phase

| File | Change | Why |
|---|---|---|
| `internal/kdf/stages.go` | **Bug fix (HF-5).** The §5.3 keyed-hash round key for `i ≥ 1` is `buf[0:32]`; when the buffer is shorter it is the whole buffer, not a 32-byte zero-extension. | FORMAT.md specifies this uniquely; the implementation did otherwise. Justified under the phase's code-change rule. |
| `internal/bulk/bulk.go` | Added `ThreefishCounterAfterNonce` (HF-3) and `XChaChaLegacyTruncatedNonce` (HF-4), both **off by default**. | Fixture-derived rules FORMAT.md does not describe; gated, never default. |
| `internal/cascade/cascade.go`, `internal/stream/stream.go`, `internal/decrypt/decrypt.go` | Plumb the two options through. | — |
| `cmd/oedec/main.go` | Added `-fixture-derived-rules` (off by default), whose help text states that a file needing it is **not** an independent clean-room decryption. | Honesty of reporting. |
| `internal/kdf/shortbuf_test.go`, `internal/kdf/shortbuf_helper_test.go` | **New.** Regression test for HF-5: asserts the round key is `buf[0:len(buf)]` and *not* the zero-extended form. | Required for the bug fix. |
| `internal/decrypt/historical_test.go` | **New.** Historical corpus regression suite: one case per finding and per version, a wrong-password negative control, and `TestHistoricalSpecAsWrittenStillFails`, which pins that HF-3 and HF-4 fixtures still fail without the fixture-derived rules. | Keeps the findings honest over time. |

No default behaviour changed except the HF-5 bug fix. The ambiguity-policy defaults are
unchanged: `-seq-buffer-growth refuse`, `-cascade-info literal`, binding consistency enforced,
`-fixture-derived-rules` off.

### Quality gates

| Gate | Entering the phase | After |
|---|---|---|
| `gofmt -l .` | clean | **clean** |
| `go vet ./...` | clean | **clean** |
| `staticcheck ./...` | clean | **clean** |
| `go test ./...` | 163 pass | **213 pass** |

### Current-format regression

Re-measured after every code change, as required:

```
current-format corpus: PASS = 15   BLOCKED (RandomX) = 2   other failures = 0
```

Identical to the `HISTORICAL_PRE_STATE.md` baseline. `format_versions/` also re-verified at
10/10 after the HF-5 fix. **Historical compatibility was not obtained at the cost of current
compatibility.**

---

## 7. Integrity verification

Frozen inputs and earlier-phase artifacts, re-hashed at the end and compared with
`HISTORICAL_PRE_STATE.md` §5 — **all unchanged**:

```text
93e8f0c7344945dd707b0ca5364bef8bee150d81e4f0646ad3d2603902c45a85  /input/FORMAT.md        ✓
e0a97bc2a43d7e8c3f82692d4c294f8be89dc2d2f2db35356c72c7357e42321b  AMBIGUITIES.md          ✓
c52921e037ba7ea3581bd5be3b10d4faaaeb4a9ef6b9795d18d4fff4e5edd9a8  SPEC_REVIEW_HANDOFF.md  ✓
c415606439d8ac9d2ff79a60f1a508b11b26aaeb7176759e21184cd582e64a77  PRE_VECTOR_STATE.md     ✓
a90b95bac0b5d6c1a7977c3e956db26c69c586886870b5bd81d8285d48d36d73  CONFORMANCE_PLAN.md     ✓
8a0020c5e8566613aad7d78a466bfdb395dcfb7bfd8526ea024c6d5f8e03207c  CONFORMANCE_RESULTS.md  ✓
2506472aa49298d2c007fcad58931367757e37ea1641c3795b7c185cda8175a6  CONFORMANCE_FINDINGS.md ✓
```

Go files changed during the historical phase — six modified, three added, none removed:

```text
MODIFIED  cmd/oedec/main.go
MODIFIED  internal/bulk/bulk.go
MODIFIED  internal/cascade/cascade.go
MODIFIED  internal/decrypt/decrypt.go
MODIFIED  internal/kdf/stages.go
MODIFIED  internal/stream/stream.go
ADDED     internal/decrypt/historical_test.go
ADDED     internal/kdf/shortbuf_test.go
ADDED     internal/kdf/shortbuf_helper_test.go
```

Aggregate source-tree SHA-256: `ed6b7faf…9341534f` → `d3365a70…7f8a88bd`.

**Historical fixture corpus: untouched.** No file under `conformance_historical/` was written,
renamed, truncated or regenerated at any point; a modification-time scan over the whole tree
returns zero files changed since the phase began.

---

## 8. Assessment

**Was Appendix A sufficient for the historical files actually tested?**

Partly, and the split is informative rather than uniform.

- Where the corpus supplies a credential and no unavailable primitive, **the specification
  held up well**: the entire v9→v14 ladder, including three PQC hybrid variants and two
  streaming shapes, decrypted on the frozen build with no code changes (HF-1), and 192
  fixtures passed on FORMAT.md as written.
- The single largest obstacle is not a missing rule but an **unresolved one**: §5.3 step 2
  contradicts itself, and 314 fixtures — 30% of the corpus — depend on which half a reader
  believes. The corpus settles it (truncate), but the document does not.
- **Two rules are simply absent or wrong**: §7.1.3's CTR counter placement (HF-3), which also
  affects current v14 files with Threefish payloads longer than one block, and a third XChaCha
  construction (HF-4). Neither was derivable before seeing a fixture.
- **One contradiction has no resolution at all** in the document (HF-7).
- The rest of the shortfall is environmental or informational rather than specificational:
  264 fixtures need primitives with no Go implementation, 40 use identifiers the registry never
  listed, and 30 lack a password.

**Production historical behaviour has been observed for HF-3 and HF-4, but that behaviour was
not independently derivable from FORMAT.md before access to these fixtures.** It is implemented
behind `-fixture-derived-rules`, off by default, and the 110 fixtures that need it are reported
separately from the 192 independent passes throughout this document.

Detailed diagnosis, the maintainer recommendations, and the answers on which existing
ambiguities were discriminated are in `HISTORICAL_CONFORMANCE_FINDINGS.md`.
