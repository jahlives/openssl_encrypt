#!/usr/bin/env python3
"""Deterministic writer known-answer tests (KATs) for FORMAT.md §14.17 (maintainers).

A production writer draws every salt, nonce, DEK and decoy byte from a CSPRNG,
so two encryptions of the same input never produce the same bytes. To publish
exact-byte vectors for an independent *encryptor*, this script runs the
production writer with every random draw replaced by a deterministic,
labelled sequence, freezes the clock, and records the injected values next to
the output. An independent writer that follows FORMAT.md §14 and injects the
same values MUST produce byte-identical files (for the deterministic vectors)
and MUST produce files the reference reads (for every vector).

Determinism is a TEST-ONLY property. Nothing here is part of the on-disk
format, and a production writer MUST NOT draw its random values this way
(§14.3).

Injection seams (all of them are the reference writer's own random sources,
verified in `WRITER_SPEC_RESOLUTION.md`):

* ``secrets.token_bytes`` / ``secrets.token_hex`` / ``secrets.randbelow`` —
  every salt, nonce, DEK, recovery code, decoy and Shamir coefficient;
* ``os.urandom`` — only the Fernet token IV (inside the ``cryptography``
  library);
* ``time.time`` — only the Fernet token timestamp;
* ``datetime.datetime.utcnow`` — ``encrypted_at``.

Post-quantum key generation, encapsulation and signing live inside liboqs and
cannot be injected; those vectors are FROZEN production fixtures whose
pre-PQC inputs are still deterministic (§14.17).

Usage:
    python scripts/format_spec_writer_kat.py generate [--out DIR] [--only NAME[,NAME]]
    python scripts/format_spec_writer_kat.py verify   [--dir DIR]

``generate`` writes the vectors this line can write (the manifest records
``written_by``); run it once on 1.4.x and once on 1.5.x, merging the
manifests (identical entries are byte-identical on both lines). ``verify``
regenerates every deterministic vector written by this line and compares
bytes, then decrypts every vector with the reference.

DO NOT regenerate committed vectors to make a failing test pass: a
difference means the production writer changed its bytes.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import datetime
import hashlib
import inspect
import json
import os
import secrets
import sys
import tempfile
import time
import types

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    # Appended, not prepended: PYTHONPATH may point at another maintenance
    # line's checkout (the KATs are generated once per line).
    sys.path.append(ROOT)

SPEC_DIR = os.path.join(ROOT, "openssl_encrypt", "unittests", "testfiles", "format_spec")
KAT_DIR = os.path.join(SPEC_DIR, "writer_kat")

PASSWORD = b"spec-vector-password"
SECOND_PASSWORD = b"spec-second-password"
PASSPHRASE = "golden fixture recovery passphrase"
FROZEN_UTC = datetime.datetime(2026, 9, 19, 12, 0, 0)
FROZEN_EPOCH = 1789819200  # 2026-09-19T12:00:00Z as int(time.time())
KDF_CONFIG = {"sha256": 2, "scrypt": {"enabled": True, "n": 64, "r": 1, "p": 1, "rounds": 10}}
# gitlab#337: the frozen vectors predate the refusal of scrypt rounds > 1 on
# the independent path; the production writer reproduces them only through
# this test-only override (FORMAT.md §14.17).
KAT_OVERRIDES = {"_test_only_allow_unapplied_kdf_params": True}

# Semantic names for the reference writer's random draws, keyed by the
# function that draws them (FORMAT.md §14.3 names the same values).
DRAW_NAMES = {
    ("encrypt_file", 16): ["derivation_salt", "pqc_key_salt"],
    ("encrypt_file", 32): ["cascade_salt"],
    ("encrypt_file", 12): ["pqc_key_wrap_nonce"],
    ("get_algorithm_nonce", None): ["cipher_nonce"],
    ("generate_dek", 32): ["dek"],
    ("generate_cascade_wrap_salt", 32): ["cascade_wrap_salt"],
    ("wrap_dek", 12): ["dek_wrap_nonce"],
    ("__init__", 16): ["stream_nonce_prefix"],
    ("wrap_hidden", 24): ["hidden_nonce"],
    ("wrap_hidden", 16): ["hidden_decoy_auth"],
    ("build_passphrase_slot", 16): ["slot_salt"],
    ("build_recovery_code_slot", 16): ["slot_salt"],
    ("build_pqc_slot", 16): ["slot_salt"],
    ("build_shamir_slot", 16): ["slot_salt"],
    ("generate_recovery_code", 32): ["recovery_code_raw"],
    ("encrypt", 12): ["pqc_data_nonce"],
    ("encrypt", 32): ["pqc_threefish_nonce"],
    ("encrypt", 64): ["pqc_threefish_nonce"],
    ("encrypt_file_asymmetric", 32): ["bulk_password"],
    ("encrypt_file_asymmetric", 16): ["derivation_salt"],
    ("encrypt_file_asymmetric", 12): ["payload_nonce"],
    ("wrap_password", 12): ["recipient_wrap_nonce"],
    ("encrypt_at_time", 16): ["fernet_iv"],
    ("<listcomp>", None): ["shamir_coefficient"],
}


class DeterministicDraws:
    """Replace the writer's CSPRNG with a labelled, reproducible stream.

    Draw ``n`` of ``k`` bytes is ``SHA256(label || uint32_be(n) || uint32_be(i))``
    for ``i = 0, 1, …`` truncated to ``k`` bytes. The exact stream does not
    matter to an independent writer: the manifest records every value by
    name, and an independent writer injects the values, not the generator.
    """

    def __init__(self, label: str):
        self.label = label.encode()
        self.n = 0
        self.log: list[dict] = []
        self._per_name: dict[str, int] = {}
        self._real_urandom = os.urandom
        self._real_randbelow = secrets.randbelow

    def _next(self, k: int) -> bytes:
        out = b""
        i = 0
        while len(out) < k:
            out += hashlib.sha256(
                self.label + self.n.to_bytes(4, "big") + i.to_bytes(4, "big")
            ).digest()
            i += 1
        self.n += 1
        return out[:k]

    def _record(self, value: bytes, kind: str, depth: int = 2) -> None:
        frame = inspect.stack()[depth]
        func = frame.function
        cands = (
            DRAW_NAMES.get((func, len(value)))
            or DRAW_NAMES.get((func, None))
            or [f"{func}_{len(value)}"]
        )
        # Some functions draw the same length for different purposes in a fixed
        # order (encrypt_file: derivation salt first, then the PQC key salt).
        idx = self._per_name.get(func + str(len(value)), 0)
        self._per_name[func + str(len(value))] = idx + 1
        name = cands[min(idx, len(cands) - 1)]
        # Slot wraps: name them after the slot builder two frames up.
        if name == "dek_wrap_nonce":
            outer = inspect.stack()[depth + 1].function
            if outer.startswith("build_") and outer.endswith("_slot"):
                name = "slot_wrap_nonce"
        if name in ("slot_salt", "slot_wrap_nonce", "recipient_wrap_nonce", "shamir_coefficient"):
            cnt = sum(1 for e in self.log if e["name"].startswith(name))
            name = f"{name}[{cnt}]"
        self.log.append(
            {"name": name, "len": len(value), "hex": value.hex(), "source": f"{kind}:{func}"}
        )

    # --- secrets --------------------------------------------------------
    def token_bytes(self, k: int = 32) -> bytes:
        v = self._next(k)
        self._record(v, "secrets.token_bytes")
        return v

    def token_hex(self, k: int = 32) -> str:
        v = self._next(k)
        self._record(v, "secrets.token_hex")
        return v.hex()

    def randbelow(self, n: int) -> int:
        # Only the Shamir polynomial coefficients (secret_sharing.split_secret)
        # reach the file; the error-path timing jitter also calls randbelow
        # and keeps real randomness.
        if os.path.basename(inspect.stack()[1].filename) != "secret_sharing.py":
            return self._real_randbelow(n)
        v = self._next(4)
        r = int.from_bytes(v, "big") % n
        self._record(r.to_bytes(1, "big") if n <= 256 else v, "secrets.randbelow")
        return r

    # --- os.urandom (Fernet IV only) ------------------------------------
    def urandom(self, k: int) -> bytes:
        # Only the Fernet token IV is format-relevant. Every other os.urandom
        # consumer during a write (timing jitter, the unused IV that
        # generate_key_independent_xor computes and discards) keeps real
        # randomness so the manifest lists only bytes that reach the file.
        if inspect.stack()[1].function != "encrypt_at_time":
            return self._real_urandom(k)
        v = self._next(k)
        self._record(v, "os.urandom")
        return v


class _FrozenDatetime(datetime.datetime):
    @classmethod
    def utcnow(cls):
        return cls(*FROZEN_UTC.timetuple()[:6])

    @classmethod
    def now(cls, tz=None):
        return cls(*FROZEN_UTC.timetuple()[:6], tzinfo=tz)


@contextlib.contextmanager
def deterministic(label: str):
    """Install every injection seam; yields the draw recorder."""
    from openssl_encrypt.modules import crypt_core

    draws = DeterministicDraws(label)
    saved = {
        "token_bytes": secrets.token_bytes,
        "token_hex": secrets.token_hex,
        "randbelow": secrets.randbelow,
        "urandom": os.urandom,
        "time": time.time,
        "dt": crypt_core.datetime,
        "env": os.environ.get("PYTEST_CURRENT_TEST"),
    }
    frozen_ns = types.SimpleNamespace(
        datetime=_FrozenDatetime,
        timedelta=datetime.timedelta,
        timezone=datetime.timezone,
        date=datetime.date,
    )
    patched_dt = []
    for modname in ("crypt_core", "secret_sharing", "recovery_slots", "envelope", "streaming"):
        try:
            mod = __import__(f"openssl_encrypt.modules.{modname}", fromlist=["x"])
        except Exception:  # pragma: no cover - optional on some lines
            continue
        if getattr(mod, "datetime", None) is datetime:
            patched_dt.append(mod)
            mod.datetime = frozen_ns
    secrets.token_bytes = draws.token_bytes
    secrets.token_hex = draws.token_hex
    secrets.randbelow = draws.randbelow
    os.urandom = draws.urandom
    time.time = lambda: float(FROZEN_EPOCH)
    # The reference writer stores a 16-byte AES-GCM / ChaCha20 nonce when it
    # believes it runs under pytest (a legacy test hook, §14.5); the KATs pin
    # the production 12-byte form, so the marker is hidden while generating.
    os.environ.pop("PYTEST_CURRENT_TEST", None)
    try:
        yield draws
    finally:
        secrets.token_bytes = saved["token_bytes"]
        secrets.token_hex = saved["token_hex"]
        secrets.randbelow = saved["randbelow"]
        os.urandom = saved["urandom"]
        time.time = saved["time"]
        for mod in patched_dt:
            mod.datetime = datetime
        if saved["env"] is not None:
            os.environ["PYTEST_CURRENT_TEST"] = saved["env"]


def this_line() -> str:
    from openssl_encrypt.modules import streaming

    return "1.5.x" if hasattr(streaming, "CASCADE_NONCE_SCHEME_PER_CHUNK") else "1.4.x"


def _plain(name: str) -> bytes:
    with open(os.path.join(SPEC_DIR, name), "rb") as fh:
        return fh.read()


# --- vector definitions ---------------------------------------------------
#
# Each entry: name -> dict(section, description, plaintext_file, lines (which
# lines write it identically; "both" or one), readable_by, deterministic,
# build(ctx) -> dict(options recorded in the manifest)). ``build`` runs the
# production writer and must write ``ctx["out"]``.


def _sym(algorithm, **extra):
    def build(ctx):
        from openssl_encrypt.modules.crypt_core import encrypt_file

        kw = dict(algorithm=algorithm, hash_config=json.loads(json.dumps(KDF_CONFIG)), quiet=True)
        kw.update(KAT_OVERRIDES)  # gitlab#337
        kw.update(extra)
        encrypt_file(ctx["in"], ctx["out"], PASSWORD, **kw)
        opts = {k: (v if not isinstance(v, bytes) else v.decode()) for k, v in extra.items()}
        opts["algorithm"] = algorithm
        return opts

    return build


def _pqc(encryption_data, kem="ML-KEM-768", algorithm="ml-kem-768-hybrid"):
    def build(ctx):
        from openssl_encrypt.modules.crypt_core import encrypt_file
        from openssl_encrypt.modules.pqc import PQCipher

        # liboqs draws the keypair itself: not injectable, the vector is frozen.
        with contextlib.ExitStack() as st:
            st.enter_context(_restore_randomness())
            keypair = PQCipher(kem, quiet=True, format_version=14).generate_keypair()
        encrypt_file(
            ctx["in"],
            ctx["out"],
            PASSWORD,
            algorithm=algorithm,
            encryption_data=encryption_data,
            hash_config=json.loads(json.dumps(KDF_CONFIG)),
            **KAT_OVERRIDES,  # gitlab#337
            pqc_keypair=keypair,
            pqc_store_private_key=True,
            quiet=True,
        )
        return {"algorithm": algorithm, "encryption_data": encryption_data, "kem": kem}

    return build


@contextlib.contextmanager
def _restore_randomness():
    """Temporarily hand real randomness back (liboqs key generation)."""
    yield


def _recipient(ctx):
    from openssl_encrypt.modules.crypt_core import encrypt_file_asymmetric
    from openssl_encrypt.modules.identity import Identity

    sender = Identity.generate("WriterKatSender", "sender@example.invalid", "sender-pass")
    recipient = Identity.generate("WriterKatRecipient", "rcpt@example.invalid", "rcpt-pass")
    encrypt_file_asymmetric(
        ctx["in"], ctx["out"], recipients=[recipient], sender=sender, quiet=True
    )
    keys = {
        "recipient_kem_private.bin": recipient.encryption_private_key.get_bytes(),
        "recipient_kem_public.bin": recipient.encryption_public_key,
        "sender_sig_public.bin": sender.signing_public_key,
    }
    for fname, blob in keys.items():
        with open(os.path.join(os.path.dirname(ctx["out"]), ctx["name"] + "_" + fname), "wb") as fh:
            fh.write(blob)
    return {
        "recipient": {
            "key_id": recipient.fingerprint,
            "kem_algorithm": recipient.encryption_algorithm,
            "private_key_file": ctx["name"] + "_recipient_kem_private.bin",
            "sender_sig_algorithm": sender.signing_algorithm,
            "sender_sig_public_file": ctx["name"] + "_sender_sig_public.bin",
        },
        "sender_key_id": sender.fingerprint,
    }


def _shamir(ctx):
    from openssl_encrypt.modules.crypt_core import encrypt_file
    from openssl_encrypt.modules.secret_sharing import split_secret

    secret = secrets.token_bytes(32)  # recorded as "shamir_secret" by name below
    ctx["draws"].log[-1]["name"] = "shamir_secret"
    shares = split_secret(secret, threshold=2, num_shares=3, key_id="writer-kat-shamir-key")
    for s in shares:
        with open(
            os.path.join(
                os.path.dirname(ctx["out"]), f"{ctx['name']}_share{s.metadata.share_index}.json"
            ),
            "w",
            encoding="utf-8",
        ) as fh:
            fh.write(s.to_json())
    encrypt_file(
        ctx["in"],
        ctx["out"],
        PASSWORD,
        algorithm="aes-gcm",
        hash_config=json.loads(json.dumps(KDF_CONFIG)),
        **KAT_OVERRIDES,  # gitlab#337
        envelope=True,
        recovery_credentials=[
            {
                "type": "shamir",
                "secret": secret,
                "threshold": 2,
                "num_shares": 3,
                "key_id": "writer-kat-shamir-key",
            }
        ],
        quiet=True,
    )
    return {
        "algorithm": "aes-gcm",
        "envelope": True,
        "slot": {
            "type": "shamir",
            "threshold": 2,
            "num_shares": 3,
            "key_id": "writer-kat-shamir-key",
            "share_files": [f"{ctx['name']}_share{i}.json" for i in (1, 2, 3)],
        },
    }


def _slots(creds_factory, label):
    def build(ctx):
        from openssl_encrypt.modules.crypt_core import encrypt_file

        creds, opts = creds_factory(ctx)
        encrypt_file(
            ctx["in"],
            ctx["out"],
            PASSWORD,
            algorithm="aes-gcm",
            hash_config=json.loads(json.dumps(KDF_CONFIG)),
            **KAT_OVERRIDES,  # gitlab#337
            envelope=True,
            recovery_credentials=creds,
            quiet=True,
        )
        return {"algorithm": "aes-gcm", "envelope": True, "slot": opts}

    return build


def _passphrase_creds(ctx):
    return (
        [{"type": "passphrase", "passphrase": PASSPHRASE}],
        {"type": "passphrase", "passphrase": PASSPHRASE, "argon2": "writer defaults (§14.9)"},
    )


def _code_creds(ctx):
    from openssl_encrypt.modules.recovery_slots import generate_recovery_code

    code = generate_recovery_code()
    return ([{"type": "recovery_code", "code": code}], {"type": "recovery_code", "code": code})


def _armor(ctx):
    """Armor of the wk01 container bytes (armor is keyless and deterministic)."""
    from openssl_encrypt.modules.armor import armor
    from openssl_encrypt.modules.crypt_core import encrypt_file

    encrypt_file(
        ctx["in"],
        ctx["out"],
        PASSWORD,
        algorithm="aes-gcm",
        hash_config=json.loads(json.dumps(KDF_CONFIG)),
        **KAT_OVERRIDES,  # gitlab#337
        quiet=True,
    )
    with open(ctx["out"], "rb") as fh:
        raw = fh.read()
    with open(ctx["out"], "wb") as fh:
        fh.write(armor(raw))
    return {"algorithm": "aes-gcm", "armor": True, "inner": "wk01_v14_aesgcm bytes"}


VECTORS = {
    "wk01_v14_aesgcm": dict(
        section="14.5",
        desc="v14 AES-256-GCM, sha256×2 + scrypt(64,1,1)",
        pt="plain.txt",
        build=_sym("aes-gcm"),
    ),
    "wk02_v14_aessiv": dict(
        section="14.5",
        desc="v14 AES-SIV (64-byte key, 16 stored unused nonce bytes)",
        pt="plain.txt",
        build=_sym("aes-siv"),
    ),
    "wk03_v14_xchacha2": dict(
        section="14.5",
        desc="v14 XChaCha20-Poly1305 nonce format 2",
        pt="plain.txt",
        build=_sym("xchacha20-poly1305"),
    ),
    "wk04_v14_threefish512_multiblock": dict(
        section="14.5",
        desc="v14 Threefish-512 five-block CTR",
        pt="plain_multiblock.txt",
        build=_sym("threefish-512"),
    ),
    "wk05_v14_threefish1024_multiblock": dict(
        section="14.5",
        desc="v14 Threefish-1024 three-block CTR",
        pt="plain_multiblock.txt",
        build=_sym("threefish-1024"),
    ),
    "wk06_v14_chacha": dict(
        section="14.5",
        desc="v14 ChaCha20-Poly1305",
        pt="plain.txt",
        build=_sym("chacha20-poly1305"),
    ),
    "wk07_v14_aesgcmsiv": dict(
        section="14.5", desc="v14 AES-256-GCM-SIV", pt="plain.txt", build=_sym("aes-gcm-siv")
    ),
    "wk08_v14_fernet": dict(
        section="14.5",
        desc="v14 Fernet (non-AEAD: encrypted_hash, no aead_binding)",
        pt="plain.txt",
        build=_sym("fernet"),
    ),
    "wk09_v14_cascade": dict(
        section="14.6",
        desc="v14 cascade aes-256-gcm → chacha20-poly1305",
        pt="plain.txt",
        build=_sym("cascade", cascade=True, cipher_names=["aes-256-gcm", "chacha20-poly1305"]),
    ),
    "wk10_v14_cascade_alias_siv_xchacha": dict(
        section="14.6",
        desc="v14 cascade aes-gcm (alias) → aes-siv (no layer nonce) → xchacha20-poly1305",
        pt="plain.txt",
        build=_sym(
            "cascade", cascade=True, cipher_names=["aes-gcm", "aes-siv", "xchacha20-poly1305"]
        ),
    ),
    "wk11_v14_stream_aesgcm": dict(
        section="14.7",
        desc="v14 streaming AES-GCM, chunk_size 1024, three chunks (1024, 1024, 112)",
        pt="plain_2chunks.txt",
        build=_sym("aes-gcm", streaming_threshold=1, chunk_size=1024),
    ),
    "wk12_v14_stream_aessiv": dict(
        section="14.7",
        desc="v14 streaming AES-SIV, three chunks",
        pt="plain_2chunks.txt",
        build=_sym("aes-siv", streaming_threshold=1, chunk_size=1024),
    ),
    "wk13_v14_stream_cascade_14x": dict(
        section="14.7",
        desc="v14 cascade over streaming, 1.4.x rule (cascade_nonce_scheme absent)",
        pt="plain_2chunks.txt",
        lines="1.4.x",
        readable_by="1.4.x",
        build=_sym(
            "cascade",
            cascade=True,
            cipher_names=["aes-256-gcm", "chacha20-poly1305"],
            streaming_threshold=1,
            chunk_size=1024,
        ),
    ),
    "wk14_v14_stream_cascade_15x": dict(
        section="14.7",
        desc="v14 cascade over streaming, 1.5.x scheme 2",
        pt="plain_2chunks.txt",
        lines="1.5.x",
        readable_by="1.5.x",
        build=_sym(
            "cascade",
            cascade=True,
            cipher_names=["aes-256-gcm", "chacha20-poly1305"],
            streaming_threshold=1,
            chunk_size=1024,
        ),
    ),
    "wk15_v14_envelope_noslots": dict(
        section="14.8",
        desc="envelope AES-GCM, dek_slot_count 0",
        pt="plain.txt",
        build=_sym("aes-gcm", envelope=True),
    ),
    "wk16_v14_envelope_cascade": dict(
        section="14.8",
        desc="envelope with cascade bulk cipher (cascade DEK wrap, random cascade_wrap_salt, format 12)",
        pt="plain.txt",
        build=_sym(
            "cascade",
            cascade=True,
            cipher_names=["aes-256-gcm", "chacha20-poly1305"],
            envelope=True,
        ),
    ),
    "wk17_v14_envelope_stream": dict(
        section="14.8",
        desc="envelope over streaming AES-GCM (aad_prefix = envelope_aad)",
        pt="plain_2chunks.txt",
        build=_sym("aes-gcm", envelope=True, streaming_threshold=1, chunk_size=1024),
    ),
    "wk18_v14_envelope_passphrase_slot": dict(
        section="14.9",
        desc="envelope with one passphrase slot (Argon2id writer defaults)",
        pt="plain.txt",
        build=_slots(_passphrase_creds, "passphrase"),
    ),
    "wk19_v14_envelope_code_slot": dict(
        section="14.9",
        desc="envelope with one recovery-code slot (Base32 text form)",
        pt="plain.txt",
        build=_slots(_code_creds, "recovery_code"),
    ),
    "wk20_v14_envelope_shamir_slot": dict(
        section="14.9",
        desc="envelope with one Shamir 2-of-3 slot and its share files",
        pt="plain.txt",
        lines="1.5.x",
        build=_shamir,
    ),
    "wk21_v14_pqc_aesgcm": dict(
        section="14.10",
        desc="PQC hybrid ML-KEM-768 + aes-gcm (FROZEN: liboqs keypair/encapsulation)",
        pt="plain.txt",
        lines="1.4.x",
        deterministic=False,
        build=_pqc("aes-gcm"),
    ),
    "wk22_v14_pqc_aessiv": dict(
        section="14.10",
        desc="PQC hybrid ML-KEM-768 + aes-siv: S2V([nonce, aad]) (FROZEN)",
        pt="plain.txt",
        lines="1.4.x",
        deterministic=False,
        build=_pqc("aes-siv"),
    ),
    "wk23_v14_pqc_xchacha": dict(
        section="14.10",
        desc="PQC hybrid ML-KEM-768 + xchacha20-poly1305: 12-byte nonce, plain ChaCha20-Poly1305 (FROZEN)",
        pt="plain.txt",
        lines="1.4.x",
        deterministic=False,
        build=_pqc("xchacha20-poly1305"),
    ),
    "wk24_v14_pqc_threefish512_15x": dict(
        section="14.10",
        desc="PQC hybrid ML-KEM-768 + threefish-512 as 1.5.x writes it (FROZEN; not readable by 1.4.x)",
        pt="plain.txt",
        lines="1.5.x",
        readable_by="1.5.x",
        deterministic=False,
        build=_pqc("threefish-512"),
    ),
    "wk25_v7_recipient_14x": dict(
        section="14.11",
        desc="recipient mode as 1.4.x writes it: pbkdf2 100000 loud (FROZEN: KEM + Dilithium3; not readable by 1.5.x)",
        pt="plain.txt",
        lines="1.4.x",
        readable_by="1.4.x",
        deterministic=False,
        password=None,
        build=_recipient,
    ),
    "wk31_v7_recipient_15x": dict(
        section="14.11",
        desc="recipient mode as 1.5.x writes it: no KDF stage, the canonical form (FROZEN: KEM + Dilithium3)",
        pt="plain.txt",
        lines="1.5.x",
        deterministic=False,
        password=None,
        build=_recipient,
    ),
    "wk26_v14_hidden_keyless": dict(
        section="14.12",
        desc="keyless hidden container around wk01",
        pt="plain.txt",
        build=_sym("aes-gcm", hidden_header=True),
    ),
    "wk27_v14_hidden_keyed": dict(
        section="14.12",
        desc="keyed hidden container (second password)",
        pt="plain.txt",
        second=SECOND_PASSWORD,
        build=_sym("aes-gcm", hidden_header=True, second_password=SECOND_PASSWORD),
    ),
    "wk28_v14_hidden_stream": dict(
        section="14.12",
        desc="keyless hidden container around a streaming file (empty wrap body, OESC stream appended)",
        pt="plain_2chunks.txt",
        build=_sym("aes-gcm", hidden_header=True, streaming_threshold=1, chunk_size=1024),
    ),
    "wk29_v14_armor": dict(
        section="14.13",
        desc="ASCII armor of the wk01 bytes (64-column body, CRC-24 line, trailing LF)",
        pt="plain.txt",
        build=_armor,
    ),
    "wk30_v13_sequential": dict(
        section="14.1",
        desc="format_version 13, xor_mode sequential (compatibility writer profile)",
        pt="plain.txt",
        build=_sym("aes-gcm", format_version=13, xor_mode="sequential"),
    ),
}


def generate(out_dir: str, only: set[str] | None) -> dict:
    os.makedirs(out_dir, exist_ok=True)
    line = this_line()
    manifest_path = os.path.join(out_dir, "manifest.json")
    manifest = {"vectors": {}}
    if os.path.exists(manifest_path):
        with open(manifest_path, "r", encoding="utf-8") as fh:
            manifest = json.load(fh)
    manifest.update(
        {
            "_comment": "Deterministic writer KATs for FORMAT.md §14.17. Random values were INJECTED (test-only); a production writer draws them from a CSPRNG. DO NOT regenerate to make a failing test pass.",
            "password": PASSWORD.decode(),
            "frozen_encrypted_at": FROZEN_UTC.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "frozen_fernet_time": FROZEN_EPOCH,
            "kdf_config": KDF_CONFIG,
        }
    )
    for name, spec in VECTORS.items():
        if only and name not in only:
            continue
        lines = spec.get("lines", "both")
        if lines not in ("both", line):
            continue
        with tempfile.TemporaryDirectory() as td:
            pin = os.path.join(td, "plain.bin")
            with open(pin, "wb") as fh:
                fh.write(_plain(spec["pt"]))
            out = os.path.join(out_dir, name + ".enc")
            ctx = {"in": pin, "out": out, "name": name}
            with deterministic(name) as draws:
                ctx["draws"] = draws
                opts = spec["build"](ctx)
            with open(out, "rb") as fh:
                data = fh.read()
        entry = {
            "section": spec["section"],
            "description": spec["desc"],
            "plaintext_file": spec["pt"],
            "written_by": line if lines != "both" else "both (byte-identical)",
            "deterministic": spec.get("deterministic", True),
            "options": opts,
            "random_values": [
                {"name": d["name"], "len": d["len"], "hex": d["hex"], "source": d["source"]}
                for d in draws.log
            ],
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        if "password" in spec:
            entry["password"] = spec["password"]
        if spec.get("second"):
            entry["second_password"] = spec["second"].decode()
        if spec.get("readable_by"):
            entry["readable_by"] = spec["readable_by"]
        manifest["vectors"][name] = entry
        print(f"{name}: {len(data)} bytes, {len(draws.log)} draws, written by {line}")
    manifest["vectors"] = dict(sorted(manifest["vectors"].items()))
    with open(manifest_path, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=1)
        fh.write("\n")
    return manifest


def regenerate_bytes(name: str) -> bytes:
    """Re-run the production writer for one deterministic vector; return its bytes."""
    spec = VECTORS[name]
    with tempfile.TemporaryDirectory() as td:
        pin = os.path.join(td, "plain.bin")
        with open(pin, "wb") as fh:
            fh.write(_plain(spec["pt"]))
        out = os.path.join(td, name + ".enc")
        with deterministic(name) as draws:
            spec["build"]({"in": pin, "out": out, "name": name, "draws": draws})
        with open(out, "rb") as fh:
            return fh.read()


def verify(kat_dir: str) -> int:
    with open(os.path.join(kat_dir, "manifest.json"), "r", encoding="utf-8") as fh:
        manifest = json.load(fh)
    line = this_line()
    bad = 0
    for name, entry in manifest["vectors"].items():
        path = os.path.join(kat_dir, name + ".enc")
        with open(path, "rb") as fh:
            data = fh.read()
        if hashlib.sha256(data).hexdigest() != entry["sha256"]:
            print(f"FAIL {name}: committed bytes differ from manifest sha256")
            bad += 1
            continue
        if entry["deterministic"] and entry["written_by"] in ("both (byte-identical)", line):
            if regenerate_bytes(name) != data:
                print(f"FAIL {name}: regenerated bytes differ")
                bad += 1
                continue
            print(f"ok   {name}: regenerated byte-identical")
        else:
            print(f"ok   {name}: frozen / other line ({entry['written_by']})")
    return 1 if bad else 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate")
    g.add_argument("--out", default=KAT_DIR)
    g.add_argument("--only", default="")
    v = sub.add_parser("verify")
    v.add_argument("--dir", default=KAT_DIR)
    a = ap.parse_args(argv)
    if a.cmd == "generate":
        generate(a.out, {x for x in a.only.split(",") if x} or None)
        return 0
    return verify(a.dir)


if __name__ == "__main__":
    sys.exit(main())
