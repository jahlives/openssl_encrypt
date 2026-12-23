"""Password-based envelope (DEK/KEK) wrapping for symmetric encryption.

Bulk data is encrypted under a random **Data Encryption Key (DEK)**. The DEK is
wrapped with a **Key Encryption Key (KEK)** derived from the password (the same
key ``generate_key`` already produces). Storing the wrapped DEK in the metadata
means a password change (``rekey``) only has to rewrap the small DEK rather than
re-encrypt the entire payload.

The wrap key is derived from the KEK with HKDF-SHA256 and a dedicated domain
separation label, so the KEK is never used directly as an AEAD key (and an
envelope wrap key can never collide with a key used elsewhere). The construction
otherwise mirrors the audited ``PasswordWrapper.wrap_password`` (AES-256-GCM with
a random 96-bit nonce and a 128-bit tag), but without pulling in the post-quantum
KEM machinery that ``PasswordWrapper`` instantiates.

Wrapped format: ``[nonce:12][ciphertext:32][tag:16]`` = 60 bytes for a 32-byte DEK.
"""

import base64
import binascii
import copy
import json
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .crypt_errors import DecryptionError, ValidationError
from .secure_memory import secure_memzero

# 256-bit DEK for the AEAD bulk ciphers.
DEK_SIZE = 32

# --- Envelope bulk-AEAD AAD (Option A: stable-subset binding) ---------------
# The envelope bulk ciphertext is AEAD-bound to a CANONICAL subset of the
# metadata that EXCLUDES only the KEK-gating fields a credential rekey changes:
# the whole ``derivation_config`` subtree (KDF salt + hash/kdf config) and
# ``encryption.wrapped_dek``. Everything else affects interpretation of the
# bulk ciphertext, is stable across rekey, and stays authenticated. This is
# what lets the rekey fast-path rewrap the DEK and retain the bulk ciphertext
# verbatim (``envelope_aad`` is invariant across rekey by construction).
#
# Deny-list (exclude a known-small set), NOT allow-list: any future metadata
# field is authenticated by default; a mistake fails LOUDLY (broken round-trip
# or rekey) instead of silently dropping authentication.
_AAD_EXCLUDED_TOP = ("derivation_config",)
# wrapped_dek and the recovery-slot fields are KEK/recovery-gating, not bulk
# interpretation: excluding them keeps the bulk AAD stable across credential
# rekey AND post-hoc recovery-slot add/remove. The recovery-slot set has its
# OWN DEK-keyed integrity MAC (encryption.dek_slots_mac), verified after the
# DEK is recovered on every decryption path.
#
# dek_slot_count (F17/F18, gitlab#234): the number of recovery slots is
# authenticated NOT by the bulk AAD but by the wrapped_dek AEAD (see
# wrapped_dek_aad). It MUST be excluded from the bulk AAD -- otherwise every
# slot add/remove would change the bulk AAD and force a full re-encrypt. Binding
# it into the wrapped_dek tag instead keeps slot management an O(header) rewrite
# while still failing closed when an attacker strips the slots (the password
# unwrap uses wrapped_dek_aad(count) with no legacy fallback, so a stripped or
# zeroed count no longer authenticates the retained wrapped_dek).
# cascade_wrap_salt (gitlab#319): the per-wrap salt of a cascade DEK wrap is
# redrawn on every rewrap (slot add/remove, rekey) exactly like wrapped_dek, so
# it is excluded for the same reason. Tampering with it only makes the unwrap
# fail (the salt is an AEAD derivation input, not a trust decision).
_AAD_EXCLUDED_ENCRYPTION = (
    "wrapped_dek",
    "dek_slots",
    "dek_slots_mac",
    "dek_slot_count",
    "cascade_wrap_salt",
)

# Domain-separated label for the wrapped-DEK slot-count binding. Bumping the
# version invalidates every prior binding, so it is pinned across the 1.4.x /
# 1.5.x lines.
_WRAPPED_DEK_AAD_LABEL = b"openssl_encrypt.envelope.wrapped-dek.slot-count.v1"
# Minimum acceptable KEK length (generate_key produces >= 32 bytes).
_MIN_KEK_SIZE = 32
_WRAP_NONCE_SIZE = 12
_WRAP_TAG_SIZE = 16
# Domain separation so an envelope wrap key is distinct from any other use of the KEK.
_WRAP_INFO = b"openssl_encrypt.envelope.dek-wrap.v1"

# Cascade DEK-wrap parameters. When the bulk is a cascade chain, the DEK is
# wrapped under the SAME chain so the envelope is never the weak link (breaking
# the wrap requires breaking every layer, matching the bulk's guarantee).
#
# Every cascade layer derives its key AND its nonce from HKDF(wrap_key, salt);
# wrap_key is a pure function of the KEK. Pre-gitlab#319 files used the FIXED
# salt below on the assumption that a DEK is wrapped exactly once per KEK --
# but recovery-slot add/remove re-wrap the same DEK under the same KEK with a
# different AAD, which reused every layer's (key, nonce) and let an attacker
# holding two header versions recover the layer authentication keys and forge
# a wrap for dek_slot_count 0. Each wrap therefore now draws its own random
# 32-byte salt (``generate_cascade_wrap_salt``), stored as
# ``encryption.cascade_wrap_salt``; the fixed value survives ONLY to read legacy
# files that carry no such field (``wrap_salt=None`` on unwrap). The
# format_version is pinned so wrap/unwrap agree across the 1.4.x / 1.5.x lines.
_CASCADE_WRAP_SALT = b"oesc.envelope.cascade-wrap.salt1"  # legacy (pre-#319), exactly 32 bytes
_CASCADE_WRAP_FORMAT_VERSION = 12
# Length of the per-wrap cascade salt written to encryption.cascade_wrap_salt.
CASCADE_WRAP_SALT_SIZE = 32


def generate_dek() -> bytearray:
    """Generate a fresh random DEK.

    Returns:
        A ``bytearray`` of ``DEK_SIZE`` bytes (mutable so the caller can
        ``secure_memzero`` it after use).
    """
    return bytearray(secrets.token_bytes(DEK_SIZE))


def generate_cascade_wrap_salt() -> bytes:
    """Draw a fresh random salt for one cascade DEK wrap (gitlab#319).

    Returns:
        ``CASCADE_WRAP_SALT_SIZE`` random bytes. Callers write it to
        ``encryption.cascade_wrap_salt`` next to the ``wrapped_dek`` it belongs
        to and MUST draw a new one for every wrap of the DEK.
    """
    return secrets.token_bytes(CASCADE_WRAP_SALT_SIZE)


def _check_cascade_wrap_salt(wrap_salt, *, allow_none: bool) -> bytes:
    """Validate a cascade wrap salt; ``None`` selects the legacy fixed salt."""
    if wrap_salt is None:
        if allow_none:
            return _CASCADE_WRAP_SALT
        raise ValidationError(
            "wrap_salt is required: every cascade DEK wrap needs its own random salt "
            "(generate_cascade_wrap_salt)"
        )
    if not isinstance(wrap_salt, (bytes, bytearray)) or isinstance(wrap_salt, bool):
        raise ValidationError("wrap_salt must be bytes")
    if len(wrap_salt) != CASCADE_WRAP_SALT_SIZE:
        raise ValidationError(f"wrap_salt must be exactly {CASCADE_WRAP_SALT_SIZE} bytes")
    return bytes(wrap_salt)


def cascade_wrap_salt_from_metadata(encryption: dict):
    """Decode ``encryption.cascade_wrap_salt`` for :func:`unwrap_dek_cascade`.

    Args:
        encryption: The file's ``encryption`` metadata sub-dict.

    Returns:
        The 32-byte salt, or ``None`` when the field is absent (legacy file
        wrapped with the fixed salt).

    Raises:
        ValidationError: If the field is present but is not the base64 text of
            exactly ``CASCADE_WRAP_SALT_SIZE`` bytes (fail closed; never fall
            back to the legacy salt for a malformed value).
    """
    if not isinstance(encryption, dict):
        raise ValidationError("encryption metadata must be a dict")
    if "cascade_wrap_salt" not in encryption:
        return None
    raw = encryption.get("cascade_wrap_salt")
    if not isinstance(raw, str):
        raise ValidationError("encryption.cascade_wrap_salt must be a base64 string")
    try:
        salt = base64.b64decode(raw, validate=True)
    except (ValueError, binascii.Error) as e:
        raise ValidationError("encryption.cascade_wrap_salt is not valid base64") from e
    if len(salt) != CASCADE_WRAP_SALT_SIZE:
        raise ValidationError(
            f"encryption.cascade_wrap_salt must decode to {CASCADE_WRAP_SALT_SIZE} bytes"
        )
    return salt


def envelope_aad(metadata: dict) -> bytes:
    """Compute the envelope bulk-AEAD AAD from a metadata dict.

    Returns a deterministic, canonical serialization of ``metadata`` with the
    KEK-gating fields removed: the whole ``derivation_config`` subtree and
    ``encryption.wrapped_dek``. Those are exactly the fields a credential rekey
    changes, so excluding them keeps the AAD invariant across rekey while every
    remaining (bulk-interpretation) field stays authenticated.

    The serialization sorts keys and uses compact separators so that encrypt and
    decrypt -- which build the metadata dict independently -- produce identical
    bytes. Input is deep-copied; the caller's metadata is never mutated.

    Args:
        metadata: The full file metadata dict (as written to / read from the
            file header).

    Returns:
        Canonical UTF-8 bytes suitable as AEAD associated data.

    Raises:
        ValidationError: If ``metadata`` is not a dict.
    """
    if not isinstance(metadata, dict):
        raise ValidationError("metadata must be a dict")

    reduced = copy.deepcopy(metadata)
    for key in _AAD_EXCLUDED_TOP:
        reduced.pop(key, None)
    encryption = reduced.get("encryption")
    if isinstance(encryption, dict):
        for key in _AAD_EXCLUDED_ENCRYPTION:
            encryption.pop(key, None)

    return json.dumps(reduced, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def wrapped_dek_aad(dek_slot_count):
    """Associated data binding a wrapped DEK to the recovery-slot count.

    F17/F18 (gitlab#234): the wrapped DEK is AEAD-bound to the number of
    recovery slots so an attacker cannot strip ``encryption.dek_slots`` from the
    header and have the password decrypt path silently proceed. Decrypt/unwrap
    call this with the count read from the file's metadata; because the wrapped
    ciphertext cannot be recomputed without the KEK, a stripped, zeroed, or
    altered count makes the unwrap fail closed.

    Args:
        dek_slot_count: The recovery-slot count from ``encryption.dek_slot_count``,
            or ``None`` for a legacy file that predates this binding.

    Returns:
        Canonical AAD bytes, or ``None`` when ``dek_slot_count`` is ``None`` so
        the result can be passed straight to :func:`wrap_dek` / :func:`unwrap_dek`
        and legacy files keep unwrapping with ``associated_data=None`` (there is
        NO fallback the other way -- a file wrapped WITH a binding never unwraps
        under ``None``, which is what defeats the downgrade attack).

    Raises:
        ValidationError: If ``dek_slot_count`` is not a non-negative int.
    """
    if dek_slot_count is None:
        return None
    if isinstance(dek_slot_count, bool) or not isinstance(dek_slot_count, int):
        raise ValidationError("dek_slot_count must be a non-negative int")
    if dek_slot_count < 0:
        raise ValidationError("dek_slot_count must be a non-negative int")
    return _WRAPPED_DEK_AAD_LABEL + b"|" + str(dek_slot_count).encode("ascii")


def _derive_wrap_key(kek: bytes) -> bytearray:
    """Derive the AES-256 wrap key from the KEK via HKDF-SHA256.

    Returns a mutable ``bytearray`` so the caller can zero it.
    """
    return bytearray(
        HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=_WRAP_INFO,
        ).derive(bytes(kek))
    )


def wrap_dek(dek: bytes, kek: bytes, aad: bytes = None) -> bytes:
    """Wrap a DEK under a KEK with AES-256-GCM.

    Args:
        dek: The data encryption key to protect (typically ``DEK_SIZE`` bytes).
        kek: The password-derived key encryption key (>= 32 bytes).
        aad: Optional associated data to bind into the wrap tag (e.g. the
            recovery-slot-count commitment from :func:`wrapped_dek_aad`). Must
            be supplied identically to :func:`unwrap_dek`. ``None`` (default)
            preserves the legacy unbound wrap byte-for-byte.

    Returns:
        ``nonce || ciphertext || tag`` bytes.

    Raises:
        ValidationError: If inputs are the wrong type or too short.
    """
    if not isinstance(dek, (bytes, bytearray)):
        raise ValidationError("dek must be bytes")
    if not isinstance(kek, (bytes, bytearray)):
        raise ValidationError("kek must be bytes")
    if len(dek) == 0:
        raise ValidationError("dek must not be empty")
    if len(kek) < _MIN_KEK_SIZE:
        raise ValidationError(f"kek must be at least {_MIN_KEK_SIZE} bytes")

    wrap_key = _derive_wrap_key(kek)
    try:
        nonce = secrets.token_bytes(_WRAP_NONCE_SIZE)
        ciphertext_with_tag = AESGCM(bytes(wrap_key)).encrypt(nonce, bytes(dek), aad)
        return nonce + ciphertext_with_tag
    finally:
        secure_memzero(wrap_key)


def unwrap_dek(wrapped: bytes, kek: bytes, aad: bytes = None) -> bytearray:
    """Unwrap a DEK produced by :func:`wrap_dek`.

    Args:
        wrapped: The ``nonce || ciphertext || tag`` blob.
        kek: The password-derived key encryption key (>= 32 bytes).
        aad: The associated data the DEK was wrapped with (see
            :func:`wrap_dek`). Must match exactly or unwrap fails closed; this
            is what binds the recovery-slot count. ``None`` (default) unwraps a
            legacy unbound wrap.

    Returns:
        The recovered DEK as a mutable ``bytearray`` (caller should
        ``secure_memzero`` it after use).

    Raises:
        ValidationError: If inputs are the wrong type/size.
        DecryptionError: If authentication fails (wrong KEK, wrong AAD, or
            tampering).
    """
    if not isinstance(wrapped, (bytes, bytearray)):
        raise ValidationError("wrapped must be bytes")
    if not isinstance(kek, (bytes, bytearray)):
        raise ValidationError("kek must be bytes")
    if len(kek) < _MIN_KEK_SIZE:
        raise ValidationError(f"kek must be at least {_MIN_KEK_SIZE} bytes")
    if len(wrapped) < _WRAP_NONCE_SIZE + _WRAP_TAG_SIZE + 1:
        raise ValidationError("wrapped DEK is too short")

    wrap_key = _derive_wrap_key(kek)
    try:
        nonce = bytes(wrapped[:_WRAP_NONCE_SIZE])
        ciphertext_with_tag = bytes(wrapped[_WRAP_NONCE_SIZE:])
        try:
            plaintext = AESGCM(bytes(wrap_key)).decrypt(nonce, ciphertext_with_tag, aad)
        except Exception as e:
            # Generic message: never leak key material or crypto internals.
            raise DecryptionError("Envelope DEK unwrap failed", original_exception=e)
        return bytearray(plaintext)
    finally:
        secure_memzero(wrap_key)


def wrap_dek_cascade(
    dek: bytes,
    kek: bytes,
    cipher_names: list,
    hkdf_hash: str = "sha256",
    xchacha_nonce_format: int = 1,
    aad: bytes = None,
    wrap_salt: bytes = None,
) -> bytes:
    """Wrap a DEK under the same cascade chain that protects the bulk data.

    Ensures the envelope is never weaker than the payload: an attacker must
    break every cascade layer to recover the DEK, matching the bulk's
    strongest-component guarantee (rather than reducing to a single AES-256-GCM).

    Args:
        dek: The data encryption key to protect.
        kek: The password-derived key encryption key (>= 32 bytes).
        cipher_names: The cascade cipher chain (same as the bulk's cipher_chain).
        hkdf_hash: HKDF hash for the cascade key derivation.
        xchacha_nonce_format: XChaCha nonce format for any xchacha layer in the
            wrap chain. MUST mirror the file's bulk construction (i.e. the
            file's ``encryption.xchacha_nonce_format``) so the envelope and the
            bulk agree: 2 for new real-192-bit files, 1 for legacy files. The
            wrap blob carries no flag of its own, so the caller is responsible
            for passing the value the file's metadata declares (absent => 1).
            Defaults to 1 so any caller that does not opt in stays byte-for-byte
            on the legacy derivation.
        aad: Optional associated data (see :func:`wrapped_dek_aad`).
        wrap_salt: REQUIRED. The fresh random salt for THIS wrap, from
            :func:`generate_cascade_wrap_salt`; the caller stores it as
            ``encryption.cascade_wrap_salt``. Every layer's key and nonce are
            derived from it, so reusing a salt under the same KEK reuses every
            layer's (key, nonce) (gitlab#319). There is deliberately no default.

    Returns:
        The cascade-wrapped DEK bytes.

    Raises:
        ValidationError: If inputs are the wrong type or too short, or
            ``wrap_salt`` is missing or not ``CASCADE_WRAP_SALT_SIZE`` bytes.
    """
    from .cascade import CascadeConfig, CascadeEncryption

    if not isinstance(dek, (bytes, bytearray)) or len(dek) == 0:
        raise ValidationError("dek must be non-empty bytes")
    if not isinstance(kek, (bytes, bytearray)) or len(kek) < _MIN_KEK_SIZE:
        raise ValidationError(f"kek must be at least {_MIN_KEK_SIZE} bytes")
    if not cipher_names:
        raise ValidationError("cipher_names must be a non-empty cascade chain")
    salt = _check_cascade_wrap_salt(wrap_salt, allow_none=False)

    config = CascadeConfig(cipher_names=list(cipher_names), hkdf_hash=hkdf_hash)
    enc = CascadeEncryption(
        config,
        format_version=_CASCADE_WRAP_FORMAT_VERSION,
        xchacha_nonce_format=xchacha_nonce_format,
    )
    wrap_key = _derive_wrap_key(kek)
    try:
        return enc.encrypt(bytes(dek), bytes(wrap_key), salt, associated_data=aad)
    finally:
        secure_memzero(wrap_key)


def unwrap_dek_cascade(
    wrapped: bytes,
    kek: bytes,
    cipher_names: list,
    hkdf_hash: str = "sha256",
    xchacha_nonce_format: int = 1,
    aad: bytes = None,
    wrap_salt: bytes = None,
) -> bytearray:
    """Unwrap a DEK produced by :func:`wrap_dek_cascade`.

    Args:
        wrapped: The cascade-wrapped DEK blob.
        kek: The password-derived key encryption key (>= 32 bytes).
        cipher_names: The cascade cipher chain used to wrap (the bulk chain).
        hkdf_hash: HKDF hash for the cascade key derivation.
        xchacha_nonce_format: XChaCha nonce format the wrap was produced with.
            Must match the file's ``encryption.xchacha_nonce_format`` (absent
            => legacy 1, as written by pre-backport 1.4.x); passing the wrong
            value makes the DEK unrecoverable. Defaults to 1 so legacy files
            unwrap unchanged.
        aad: The associated data the DEK was wrapped with.
        wrap_salt: The file's ``encryption.cascade_wrap_salt`` (decoded, 32
            bytes), or ``None`` for a legacy file that carries no such field
            and was wrapped with the historical fixed salt. There is NO fallback
            the other way: a salted wrap never unwraps under the fixed salt.

    Returns:
        The recovered DEK as a mutable ``bytearray``.

    Raises:
        ValidationError: If inputs are the wrong type/size.
        DecryptionError: If authentication fails (wrong KEK, wrong salt, or
            tampering).
    """
    from .cascade import CascadeConfig, CascadeEncryption

    if not isinstance(wrapped, (bytes, bytearray)) or len(wrapped) == 0:
        raise ValidationError("wrapped must be non-empty bytes")
    if not isinstance(kek, (bytes, bytearray)) or len(kek) < _MIN_KEK_SIZE:
        raise ValidationError(f"kek must be at least {_MIN_KEK_SIZE} bytes")
    if not cipher_names:
        raise ValidationError("cipher_names must be a non-empty cascade chain")
    salt = _check_cascade_wrap_salt(wrap_salt, allow_none=True)

    config = CascadeConfig(cipher_names=list(cipher_names), hkdf_hash=hkdf_hash)
    dec = CascadeEncryption(
        config,
        format_version=_CASCADE_WRAP_FORMAT_VERSION,
        xchacha_nonce_format=xchacha_nonce_format,
    )
    wrap_key = _derive_wrap_key(kek)
    try:
        plaintext = dec.decrypt(bytes(wrapped), bytes(wrap_key), salt, associated_data=aad)
        return bytearray(plaintext)
    except (DecryptionError, ValidationError):
        raise
    except Exception as e:
        raise DecryptionError("Envelope cascade DEK unwrap failed", original_exception=e)
    finally:
        secure_memzero(wrap_key)
