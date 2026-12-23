# Remaining work after the 2026-12-13 code review of the FORMAT.md 1.4.3 evidence update

Scope of the review: commits `efffe901` (1.5.x) / `2599651d` (1.4.x), the
docs-only "FORMAT.md 1.4.3 evidence update" of 2026-09-21. Ten findings
survived verification. Three are closed by 1.5.x `edf240aa` + `b28a7f18`
(1.4.x `3c0b213c` + `d194910e`; gitlab#312 note_5281). The seven below remain.
Tracking: gitlab#312 / github#190. Every item applies to BOTH lines; FORMAT.md,
the companion records and `test_format_md_integrity.py` are byte-identical
across lines and must stay so.

Status of the current text was re-checked against the files on 2026-12-13
(grep for the quoted phrases), not against the review output.

## Closed

- [x] F1 — §14.18 recipient-mode "independent writer" cells asserted a
  Rust-writer run with no evidence in the repository. Cells back to "no";
  §14.11 retitled "Interoperability report held outside this repository";
  dated addendum in `FORMAT_1_4_3_RECIPIENT_KEY_ID.md`.
- [x] F8 — the evidence commit pinned nothing in the integrity lint. §14.11
  block, §14.18 row and column rule, withdrawn phrases and `MIN_LINES` 6650
  are pinned.
- [x] F6 — readers labelled "1.4.9-stable" although the recorded run used
  tree a6792179. FORMAT.md and CHANGELOG no longer name reader versions for
  the Rust run; the one remaining mention (record §Finding, line 14)
  describes the original placeholder failure, not the regeneration.

## Decisions needed first (they fix the wording of everything below)

- [ ] **F3 — what counts as "independent writer exercised"?**
  `FORMAT_1_4_WRITER_FOLLOWUP.md` (table row "Python writer rehearsal")
  records the frozen independent Python writer's fresh ciphertexts accepted
  by both production readers: 32 / 32 symmetric and PQC paths, 5 / 5 slot
  unlocks, 2 / 2 recipient files. That evidence IS in the repository
  (`_independent_python_writer/WRITER_INTEROP_RESULTS.md` is untracked, but
  the record is tracked). Today every §14.18 row is "no", so the matrix is
  consistent but arguably too strict.
  Options: (a) in-repo Python-writer runs count → flip the rows that record
  covers to "yes (FORMAT_1_4_WRITER_FOLLOWUP.md)" and pin them; (b) they do
  not count (e.g. the criterion is a non-Python writer, or a fresh-randomness
  run with committed artifact hashes) → state that criterion in the §14.18
  lead so the exclusion is visible.
- [ ] **F4 — independence criterion loosened.** §14.18 (line ~6391) now says
  "written from this specification, using §14 as the normative writer
  contract together with the sections it cross-references"; §13.0 (lines
  ~1521, ~1595) still says "written from spec 1.1 alone … imports nothing
  from the package". The two matrices state different independence rules,
  and §14 already incorporates cited sections by reference, so the loosening
  bought nothing. Recommended wording: "written from this specification
  alone (§14 and the sections it cites; no access to the reference source)".
  Add the phrase to `REQUIRED_PHRASES` and the loosened one to
  `FORBIDDEN_PHRASES`.

## Wording fixes (land together with the two decisions, one commit per line)

- [ ] **F2 — Go/Rust reader leg.** The §14.18 column definition (line ~6394)
  routes the conformance run "→ the Go and Rust readers", but
  `CONFORMANCE_FINDINGS.md` (~line 350) records that the Go reader implements
  neither hybrid nor recipient mode. Qualify the leg ("where the clean-room
  reader implements the path") or drop it.
- [ ] **F7 — version signal.** Header still says "spec version unchanged"
  while the §14.18 column definition and rule text have been rewritten twice
  (2026-09-21, 2026-12-13). Every earlier no-format-change edit (1.3.1,
  1.3.2, 1.4.1, 1.4.2, 1.4.3) bumped the patch digit. Either bump to 1.4.4
  with the F2/F3/F4 wording, or add one header sentence that distinguishes
  evidence-only cell updates from definitional edits. Recommendation: bump.
- [ ] **F9 — restated evidence.** Reduced (the "So far only …" enumeration is
  gone) but the recipient-row cells are still phrases; §13.0 precedent uses a
  short token plus pointer. Use "no (§14.11)" in both cells once F3 settles
  the row's final value. Keep the single narrative in §14.11; header and
  CHANGELOG point at it.
- [ ] **F10 — duplicated history tail.** The "History preserved: …" sentences
  at the end of the §14.11 block repeat the header 1.4.3 entry, §9.2 and the
  record. Replace with a pointer to §9.2 and
  `FORMAT_1_4_3_RECIPIENT_KEY_ID.md`; update the pinned phrases if the
  block heading changes.
- [ ] **F5 — stale maintainer records.** `WRITER_SPEC_RESOLUTION.md` lines
  118–121 still say "No independent *writer* exists yet; §14.18's last two
  columns are 'no' by design"; `FORMAT_1_4_2_RUST_WRITER_FOLLOWUP.md` line 30
  still says fresh-reader interoperability "remains a later step". Both need
  a dated addendum: independent Python and Rust writers exist; the Rust
  recipient-mode run is reported outside the repository (§14.11); the cells
  stay "no" until its evidence is committed (or until F3 flips the
  Python-covered rows).

## Separate follow-up (not a wording fix)

- [ ] **Commit the Rust run's evidence** so the recipient-mode row can flip
  back. Needed: the regenerated Rust `recipient.enc` plus recipient identity
  and sender public identity (then both readers are run here and the record
  is written from the run), or the run data itself — SHA-256 and size of the
  regenerated and the placeholder artifacts, exact decrypt commands with exit
  codes, reader commits or `--version` strings. The clean-room Rust writer is
  not on the GitLab host (`world/openssl_encrypt_light` is the password-only
  Light tool; `world/openssl_encrpyt_light` is an empty repository). When it
  lands: edit the §14.18 row, the §14.18 lead, the §14.11 heading and the
  integrity-test pins in one commit per line.

## Not findings, noted for the record

- The review stated that the `changelog` skill exempts docs-only changes. It
  does not ("all other changes … ALWAYS go to CHANGELOG.md"); the evidence
  commit did carry a CHANGELOG entry, so nothing was missed.
- `_independent_python_writer/` is deliberately untracked and was out of
  scope; do not `git clean` it.
