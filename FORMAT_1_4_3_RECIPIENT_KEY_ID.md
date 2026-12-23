# FORMAT_1_4_3_RECIPIENT_KEY_ID.md — FORMAT.md 1.4.2 → 1.4.3: asymmetric `key_id` is the identity fingerprint

Maintainer record of one narrow correction found by the independent Rust
writer's interoperability run. Tracking: gitlab#312 / github#190. No
production behaviour, no fixture, no writer KAT and no clean-room artifact
changed; on-disk `format_version` remains 14.

## Finding

A Rust writer implemented from FORMAT.md 1.4.2 emitted
`asymmetric.recipients[].key_id = "aabbcc"` and `sender.key_id = "ddeeff"`,
following the spec's description of `key_id` as "opaque identifiers produced
by the identity store … the writer receives them from the identity layer".
The production readers (1.4.9-stable, 1.5.0-dev) failed at recipient lookup
before decapsulation; with only `key_id` patched to the recipient's real
fingerprint the same file decrypted (signature check disabled because the
patch invalidated it), proving the ML-KEM / wrap-v3 / KDF / payload
construction interoperable. The defect was the identifier semantics in the
specification.

## Production behaviour verified (both lines, code read as maintainer)

| Item | 1.4.x | 1.5.x |
|---|---|---|
| writer | `"key_id": recipient.fingerprint`, `"sender": {"key_id": sender.fingerprint, …}` (`crypt_core.encrypt_file_asymmetric`) | identical |
| reader recipient match | `if r["key_id"] == recipient.fingerprint:` (exact string) | identical |
| reader sender resolution without `--verify-from` | `store.get_by_fingerprint(metadata.asymmetric.sender.key_id)` | identical |
| fingerprint | `pqc_signing.calculate_fingerprint_v2`: SHA-256 over `b"openssl_encrypt-identity-fingerprint-v2\x00" ‖ LP(kem_alg) ‖ LP(kem_pk) ‖ LP(sig_alg) ‖ LP(sig_pk)` (LP = 4-byte big-endian length), rendered as 32 lowercase hex pairs joined by `:`; used by `Identity.generate`; recomputed and enforced by `import_public` and `load` (v1 `SHA256(kem_pk ‖ sig_pk)` also accepted for pre-v2 identities) | identical |
| empirical | a store-created identity's exported fingerprint equals the from-the-spec recomputation (`72:1d:1a:…:9f:f2`) | — |

## FORMAT.md changes (1.4.3)

| Section | Old wording | New rule |
|---|---|---|
| preamble | 1.4.2 note | 1.4.3 entry |
| §9.2 "Fingerprint construction is outside this file-format specification … `key_id` strings are opaque identifiers produced by the identity store … a decryptor … never needs to recompute a fingerprint" | withdrawn (lint forbids it) | "`key_id` = identity fingerprint (normative)": (1) `recipients[].key_id` MUST equal the recipient identity fingerprint, not a caller-chosen label; (2) the reader selects the entry by exact string comparison; (3) `sender.key_id` MUST equal the sender fingerprint, which the reader looks up in its store by exact match; (4) the v2 fingerprint construction defined completely (domain tag, length-prefixed algorithm names and raw public keys, SHA-256, colon-hex rendering, 95 characters); (5) legacy v1 form documented as read/copy-only; SHA-512 / BLAKE2b helper variants excluded |
| §14.11 step 5 entry / step 6 sender | "recipient fingerprint (an opaque string received from the identity layer)" | "the recipient's identity fingerprint — the v2 construction of §9.2 … NOT an arbitrary label"; sender likewise; new paragraph "Identity fingerprints [corrected in 1.4.3]": copy a stored fingerprint unchanged, compute v2 for created identities, placeholders such as `"aabbcc"` are never conforming |

A fingerprint algorithm definition had to be **added** (it was not defined
anywhere in FORMAT.md before; §9.2 only said "colon-separated lowercase hex
digests of the public key material").

## Rust writer follow-up — environment boundary

The independent Rust writer and its artefacts are not present in this
repository checkout (only `_independent_python_writer/` is); the Rust
regeneration therefore could not be performed here. The required Rust change
is confined to its asymmetric recipient-writing module: replace the literal
`key_id` values with the §9.2 v2 fingerprint computed from the recipient's
and sender's `(kem_algorithm, kem_public_key, sig_algorithm, sig_public_key)`,
then regenerate `recipient.enc`; nothing else in the Rust writer changes.
The original failed artefact (or its recorded hash) must be preserved next to
the regenerated one, with the note that the failure was the specification's
identifier ambiguity, not the cryptographic construction.

*Addendum 2026-12-13.* The clean-room environment later reported that the
regenerated Rust artefact was accepted unmodified by both production readers
with signature verification enabled (FORMAT.md §14.11 carries that report as
informative text). None of that run's evidence — artefact hashes and sizes,
command log, reader commits or version strings — has been committed to this
repository, so it is not re-verifiable here and FORMAT.md §14.18 keeps the
recipient-mode "independent writer" cells at "no". The tables below record
the in-repository Python-writer run only.

To exercise the corrected rule end to end in this environment, the frozen
independent Python writer (unchanged; like the Rust writer it takes `key_id`
as an input) was driven by a harness that computes the fingerprint from the
new §9.2 text (`keyid_interop.py`); production readers ran as subprocess
black boxes. Harness boundary: the production CLI cannot create an identity
from externally generated private keys, so the recipient identity was placed
into a temporary production identity store with a maintainer-side shim
(`keyid_store_shim.py`, production `Identity.save`); the store's own
load-time fingerprint recomputation then validated the §9.2 value. The
sender's public identity was imported through the production `identity
import` command, whose fingerprint recomputation also accepted it — this is
the step that had failed in the earlier Python rehearsal when the sender used
a placeholder.

### Regenerated artefacts (independent writer, one identity pair)

| File | SHA-256 | Size |
|---|---|---|
| `placeholder.enc` (pre-1.4.3 reading: `key_id` `aabbcc` / `ddeeff`) | `97c0cdb9667e32af3cd414523fb5ae2762826481e3f6c9e9c0edd7bd1d525a0a` | 8 837 |
| `recipient.enc` (§9.2 fingerprints) | `0723a6165e75021965a4edca91c859252341fd5ca828d802ba1dab49a0c2ffaf` | 9 073 |

Recipient fingerprint `25:c1:46:d8:8a:e2:6b:d3:cb:b5:0a:76:e9:d2:d4:e1:a9:91:eb:35:bc:79:dd:10:60:36:cd:94:ac:15:e3:67`,
sender fingerprint `75:a3:e2:23:d1:90:1b:6c:85:9b:8b:4b:82:4d:06:a9:1e:ea:a6:c7:a8:ef:47:2e:6c:d2:48:ae:5e:e0:86:5b`
(both computed from the spec text only).

### Interoperability (no metadata patching)

| Step | 1.4.x (a6792179 tree) | 1.5.x (1744aa25 tree) |
|---|---|---|
| sender public identity import (store recomputes fingerprint) | ACCEPTED | ACCEPTED |
| recipient identity loads (fingerprint recomputed on load) | ok | ok |
| `placeholder.enc`, any mode | REJECTED: "File is not encrypted for recipient … (fingerprint: 25:c1:…)" — fails at lookup, as the rule predicts | same |
| `recipient.enc` `--with-key --no-verify` (recipient lookup → ML-KEM-768 decapsulation → wrap-v3 unwrap → SHA-512×5 / BLAKE2b×3 → AES-GCM payload) | ACCEPTED, plaintext exact | ACCEPTED, plaintext exact |
| `recipient.enc` `--verify-from rust-like-sender` (Dilithium3 signature verified) | ACCEPTED, plaintext exact | ACCEPTED, plaintext exact |
| `recipient.enc` with no sender flag (sender auto-resolved from `sender.key_id`) | ACCEPTED, plaintext exact | ACCEPTED, plaintext exact |

## Regression tests

`unittests/test_format_recipient_key_id.py` (new): writer `key_id`s equal the
identity fingerprints; the fingerprint equals a from-the-spec v2
reimplementation; no placeholder is emitted; recipient selection is an exact
match (a copy with `key_id = "aabbcc"` fails at lookup with verification
skipped); the committed recipient vectors carry fingerprint-shaped ids.
`test_format_md_integrity.py`: the 1.4.3 phrases are required and the
withdrawn "opaque identifier" wording is forbidden.

## Integrity

No unrelated format behaviour changed; no existing vector, fixture, writer
KAT or clean-room artefact changed; no on-disk format change.
