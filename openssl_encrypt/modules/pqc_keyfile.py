#!/usr/bin/env python3
"""The ``.pqc`` keyfile private-key wrapping KDF (gitlab#131 / F16, gitlab#363).

A ``--pqc-keyfile`` stores a long-lived PQC private key wrapped under a
password-derived AES-256-GCM key. New keyfiles derive that key with Argon2id
and record a self-describing ``key_kdf`` descriptor. Keyfiles written before
gitlab#131 carry no ``key_kdf`` and used PBKDF2-HMAC-SHA256 100k (below the
OWASP floor) plus a redundant trailing SHA-256; they still unwrap via the
legacy branch, so the change is backward compatible.

This module is the single implementation (gitlab#363): the ``crypt_cli``
keyfile writer/reader and the ``keystore_utils.get_pqc_key_for_decryption``
unwrapper both delegate here. Before, the latter hard-coded the legacy PBKDF2
derivation and ignored ``key_kdf``, so an Argon2id-wrapped keyfile silently
failed to load through it. The module imports nothing project-specific and no
optional dependency at import time (argon2 is imported on first use).
"""

import hashlib
from typing import Any, Dict, Optional

PQC_KEYFILE_ARGON2_TIME_COST = 3
PQC_KEYFILE_ARGON2_MEMORY_KIB = 65536  # 64 MiB
PQC_KEYFILE_ARGON2_PARALLELISM = 4
# Upper bounds for Argon2 cost read from an (untrusted) keyfile: a tampered
# keyfile could otherwise declare a huge memory_cost and OOM the host on decrypt
# before the AES-GCM tag authenticates (same class as gitlab#128/#129). Mirrors
# identity_protection._validate_identity_argon2_params.
PQC_KEYFILE_ARGON2_MAX_TIME = 64
PQC_KEYFILE_ARGON2_MAX_MEMORY = 2 * 1024 * 1024  # KiB (2 GiB)
PQC_KEYFILE_ARGON2_MAX_PARALLELISM = 16

# Legacy (pre-gitlab#131) iteration count, kept only so existing keyfiles
# still unwrap; never used for a new keyfile.
_LEGACY_PBKDF2_ITERATIONS = 100000


def new_pqc_keyfile_kdf() -> Dict[str, Any]:
    """Return the KDF descriptor stored in a freshly written .pqc keyfile.

    Returns:
        A JSON-serialisable Argon2id descriptor with the current cost
        parameters.
    """
    return {
        "type": "argon2id",
        "time_cost": PQC_KEYFILE_ARGON2_TIME_COST,
        "memory_cost": PQC_KEYFILE_ARGON2_MEMORY_KIB,
        "parallelism": PQC_KEYFILE_ARGON2_PARALLELISM,
    }


def derive_pqc_keyfile_key(
    keyfile_password: bytes, key_salt: bytes, kdf: Optional[Dict[str, Any]]
) -> bytes:
    """Derive the 32-byte AES-256-GCM key that wraps a .pqc keyfile private key.

    Args:
        keyfile_password: The keyfile password.
        key_salt: The per-keyfile random salt.
        kdf: The keyfile's ``key_kdf`` descriptor, or ``None`` for a legacy
            keyfile written before gitlab#131 (PBKDF2-SHA256 100k + a redundant
            trailing SHA-256).

    Returns:
        A 32-byte wrapping key.

    Raises:
        ValueError: On an unsupported or out-of-range KDF descriptor.
    """
    if kdf is None:
        # Legacy keyfiles (pre-gitlab#131 F16): PBKDF2-SHA256 100k, then a
        # redundant SHA-256 kept only so existing keyfiles still decrypt.
        return hashlib.sha256(
            hashlib.pbkdf2_hmac("sha256", keyfile_password, key_salt, _LEGACY_PBKDF2_ITERATIONS)
        ).digest()

    ktype = kdf.get("type") if isinstance(kdf, dict) else None
    if ktype != "argon2id":
        raise ValueError(f"Unsupported .pqc keyfile KDF type: {ktype!r}")

    time_cost = kdf.get("time_cost")
    memory_cost = kdf.get("memory_cost")
    parallelism = kdf.get("parallelism")
    for name, value, lo, hi in (
        ("time_cost", time_cost, 1, PQC_KEYFILE_ARGON2_MAX_TIME),
        ("memory_cost", memory_cost, 8, PQC_KEYFILE_ARGON2_MAX_MEMORY),
        ("parallelism", parallelism, 1, PQC_KEYFILE_ARGON2_MAX_PARALLELISM),
    ):
        # bool is an int subclass; reject it and any non-int explicitly.
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"Invalid .pqc keyfile Argon2 {name}: {value!r}")
        if not (lo <= value <= hi):
            raise ValueError(
                f".pqc keyfile Argon2 {name} out of allowed range [{lo}, {hi}]: {value}"
            )

    from argon2.low_level import Type, hash_secret_raw

    return hash_secret_raw(
        secret=keyfile_password,
        salt=key_salt,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
        hash_len=32,
        type=Type.ID,
    )
