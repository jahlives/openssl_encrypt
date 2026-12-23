#!/usr/bin/env python3
"""
Subparser implementation for crypt_cli to provide command-specific help.

This module patches the main function to use subparsers for 1.0.0 branch.
Filters out 1.1.0-only algorithms (MAYO and CROSS) that are not available in 1.0.0.
"""

import argparse

from .crypt_cli_helper import add_extended_algorithm_help
from .crypt_core import EncryptionAlgorithm
from .crypt_utils import ExplicitAlgorithmAction, ExplicitValueAction
from .pqc import PQC_SUBPARSER_DATA_CIPHERS

# Cascade presets for multi-layer encryption
CASCADE_PRESETS = {
    "standard": ["aes-256-gcm", "chacha20-poly1305"],
    "paranoia": ["aes-256-gcm", "chacha20-poly1305", "threefish-512"],
}

# Import registry helper functions
try:
    from .registry import format_algorithm_help  # noqa: F401
    from .registry import (
        get_available_ciphers,
        get_available_hashes,
        get_available_kdfs,
        get_available_kems,
        get_available_signatures,
    )

    REGISTRY_AVAILABLE = True
except ImportError:
    REGISTRY_AVAILABLE = False


def get_available_algorithms_1_0():
    """Get only algorithms available in 1.0.0 (excludes MAYO and CROSS)."""
    # 1.1.0-only algorithms that should be excluded from 1.0.0
    excluded_algorithms = {
        "mayo-1-hybrid",
        "mayo-3-hybrid",
        "mayo-5-hybrid",
        "cross-128-hybrid",
        "cross-192-hybrid",
        "cross-256-hybrid",
    }

    available = []
    for algo in EncryptionAlgorithm:
        if algo.value not in excluded_algorithms:
            available.append(algo.value)

    return available


def _piv_slot_arg(value):
    """Parse a PIV slot given as hex (9a/0x9a) or as an int. Returns an int.

    Slot 9c is rejected up front: signing on 9c requires per-signature
    context-specific re-authentication (``CKA_ALWAYS_AUTHENTICATE``), which this
    backend does not perform, so a 9c key fails at signing time with
    ``CKR_USER_NOT_LOGGED_IN`` (see PIV_BACKEND.md). Rejecting it here turns that
    confusing runtime failure into a clear message (gitlab#163).
    """
    try:
        parsed = int(value, 16) if isinstance(value, str) else int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(f"invalid PIV slot: {value!r} (use 9a, 9d, or 9e)")
    if parsed == 0x9C:
        raise argparse.ArgumentTypeError(
            "PIV slot 9c is not supported by this backend: signing on 9c needs "
            "per-signature re-authentication (CKA_ALWAYS_AUTHENTICATE) that this "
            "backend does not perform. Use 9a, 9d, or 9e."
        )
    if parsed not in (0x9A, 0x9D, 0x9E):
        raise argparse.ArgumentTypeError(
            f"unsupported PIV slot {value!r}; choose one of 9a, 9d, 9e"
        )
    return parsed


def _hsm_serial_arg(text):
    """argparse type for ``--hsm-serial``; the message never repeats the input."""
    from .hsm_cr_pepper import parse_serial_text

    try:
        return parse_serial_text(text)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "a device serial is a non-negative decimal number"
        ) from None


def _add_piv_hsm_arguments(group):
    """Add the device choice and the PIV/PKCS#11 backend arguments to an HSM argument group.

    ``--hsm-serial`` applies to the challenge-response tokens. The PIV
    arguments apply only when ``--hsm piv`` is selected. For PIV, ``--hsm-slot`` is
    reused as the PKCS#11 slot index. The PIN is never a CLI argument -- it is
    prompted interactively with getpass, or supplied by a Bio key's fingerprint.
    """
    group.add_argument(
        "--hsm-serial",
        type=_hsm_serial_arg,
        metavar="SERIAL",
        help="Use the challenge-response token with this serial number. Needed "
        "only when several tokens are connected and the file does not name "
        "one of them; a token that exposes no serial (OnlyKey) cannot be "
        "chosen this way. The environment variable OPENSSL_ENCRYPT_HSM_SERIAL "
        "does the same.",
    )
    group.add_argument(
        "--hsm-pkcs11-lib",
        metavar="PATH",
        help="Path to the PKCS#11 module for '--hsm piv' (e.g. /usr/lib/opensc-pkcs11.so "
        "or the YubiKey ykcs11 module). Required for the PIV backend.",
    )
    group.add_argument(
        "--hsm-piv-slot",
        type=_piv_slot_arg,
        metavar="SLOT",
        default=0x9A,
        help="PIV key slot to sign with: 9a (Authentication, default), 9d (Key "
        "Management), or 9e (Card Authentication). Slot 9c is not supported "
        "(it requires per-signature re-authentication this backend does not do). "
        "Use a key that serves nothing else: the pepper is derived from a signature "
        "over a value computed from the file's public salt, so a key that also "
        "signs for SSH, TLS or other applications can be made to reveal it.",
    )
    group.add_argument(
        "--hsm-biometric",
        action="store_true",
        help="For '--hsm piv' with a biometric (Bio) key: skip the PIN prompt and "
        "authenticate by fingerprint touch instead.",
    )


def _add_keyring_arguments(subparser):
    """Add keyring integration arguments to a subparser.

    The keyring package is an optional dependency. If not installed,
    these flags print a clear error message and exit.
    """
    keyring_group = subparser.add_argument_group(
        "Keyring options", "OS keyring integration (requires 'keyring' package)"
    )
    keyring_group.add_argument(
        "--keyring-store",
        metavar="LABEL",
        help="Store the password in the OS keyring under LABEL once the operation has "
        "succeeded: a run that is refused or fails stores nothing, a decryption stores "
        "only a password that opened the file, and rekey stores the new password.",
    )
    keyring_group.add_argument(
        "--keyring-load",
        metavar="LABEL",
        help="Load password from the OS keyring by LABEL instead of prompting",
    )
    # --keyring-remove is deliberately NOT declared here. It is handled by a
    # raw-argv pre-scan in main() before any parsing, and nothing ever reads
    # args.keyring_remove -- so declaring it on a subcommand advertised a
    # credential-removal control in `encrypt --help` that did nothing at all
    # (follow-up review of gitlab#177). It remains a top-level option.


def _add_hash_kdf_arguments(subparser):
    """Add hash algorithm and KDF argument groups to a subparser.

    Shared by encrypt, decrypt, rekey, and derive-password parsers to avoid
    duplicating ~300 lines of argument definitions.
    """
    # Hash options
    hash_group = subparser.add_argument_group("Hash options")

    if REGISTRY_AVAILABLE:
        hash_group.description = "Hash algorithm configuration. Use 'list-algorithms --category=hashes' to see all available hash functions."

    hash_group.add_argument(
        "--kdf-rounds",
        type=int,
        default=0,
        help=(
            "Default number of rounds for all KDFs when enabled without specific rounds (overrides the default of 10). Scrypt and Balloon "
            "take it only on the sequential chain: the default independent-XOR derivation runs "
            "them once (gitlab#337)"
        ),
    )

    # SHA family arguments
    hash_group.add_argument(
        "--sha512-rounds",
        type=int,
        nargs="?",
        const=1,
        default=0,
        help="Number of SHA-512 iterations (default: 1,000,000 if flag provided without value)",
    )
    hash_group.add_argument(
        "--sha384-rounds",
        type=int,
        nargs="?",
        const=1,
        default=0,
        help="Number of SHA-384 iterations (default: 1,000,000 if flag provided without value)",
    )
    hash_group.add_argument(
        "--sha256-rounds",
        type=int,
        nargs="?",
        const=1,
        default=0,
        help="Number of SHA-256 iterations (default: 1,000,000 if flag provided without value)",
    )
    hash_group.add_argument(
        "--sha224-rounds",
        type=int,
        nargs="?",
        const=1,
        default=0,
        help="Number of SHA-224 iterations (default: 1,000,000 if flag provided without value)",
    )
    hash_group.add_argument(
        "--sha3-256-rounds",
        type=int,
        nargs="?",
        const=1,
        default=0,
        help="Number of SHA3-256 iterations (default: 1,000,000 if flag provided without value)",
    )
    hash_group.add_argument(
        "--sha3-512-rounds",
        type=int,
        nargs="?",
        const=1,
        default=0,
        help="Number of SHA3-512 iterations (default: 1,000,000 if flag provided without value)",
    )
    hash_group.add_argument(
        "--sha3-384-rounds",
        type=int,
        nargs="?",
        const=1,
        default=0,
        help="Number of SHA3-384 iterations (default: 1,000,000 if flag provided without value)",
    )
    hash_group.add_argument(
        "--sha3-224-rounds",
        type=int,
        nargs="?",
        const=1,
        default=0,
        help="Number of SHA3-224 iterations (default: 1,000,000 if flag provided without value)",
    )
    hash_group.add_argument(
        "--blake2b-rounds",
        type=int,
        nargs="?",
        const=1,
        default=0,
        help="Number of BLAKE2b iterations (default: 1,000,000 if flag provided without value)",
    )
    hash_group.add_argument(
        "--blake3-rounds",
        type=int,
        nargs="?",
        const=1,
        default=0,
        help="Number of BLAKE3 iterations (default: 1,000,000 if flag provided without value)",
    )
    hash_group.add_argument(
        "--shake256-rounds",
        type=int,
        nargs="?",
        const=1,
        default=0,
        help="Number of SHAKE-256 iterations (default: 1,000,000 if flag provided without value)",
    )
    hash_group.add_argument(
        "--shake128-rounds",
        type=int,
        nargs="?",
        const=1,
        default=0,
        help="Number of SHAKE-128 iterations (default: 1,000,000 if flag provided without value)",
    )

    # Scrypt options
    scrypt_group = subparser.add_argument_group("Scrypt options")
    scrypt_group.add_argument(
        "--enable-scrypt", action="store_true", help="Use Scrypt password hashing"
    )
    scrypt_group.add_argument(
        "--scrypt-rounds",
        type=int,
        default=0,
        help=(
            "Scrypt rounds. The independent-XOR derivation (the default) runs scrypt once: the "
            "value defaults to 1 there and a value above 1 is refused (gitlab#337) - raise "
            "--scrypt-n instead. Only the sequential chain iterates it (default there: 10)"
        ),
    )
    scrypt_group.add_argument("--scrypt-n", type=int, help="Scrypt N parameter (CPU/memory cost)")
    scrypt_group.add_argument(
        "--scrypt-r", type=int, default=8, help="Scrypt r parameter (block size)"
    )
    scrypt_group.add_argument(
        "--scrypt-p",
        type=int,
        default=1,
        help="Scrypt p parameter (parallelization factor)",
    )

    # Argon2 options
    argon2_description = "Configure Argon2 memory-hard function parameters"
    if REGISTRY_AVAILABLE:
        argon2_description += (
            ". Use 'list-algorithms --category=kdfs' to see all available KDF algorithms."
        )
    argon2_group = subparser.add_argument_group("Argon2 Options", argon2_description)
    argon2_group.add_argument(
        "--enable-argon2",
        action="store_true",
        default=False,
        help="Use Argon2 password hashing (requires argon2-cffi package)",
    )
    argon2_group.add_argument(
        "--argon2-rounds",
        type=int,
        default=0,
        help="Argon2 time cost parameter / rounds (default when enabled: 10)",
    )
    argon2_group.add_argument(
        "--argon2-time",
        type=int,
        default=3,
        help="Argon2 time cost parameter (default: 3)",
    )
    argon2_group.add_argument(
        "--argon2-memory",
        type=int,
        default=65536,
        help="Argon2 memory cost in KB (default: 65536 - 64MB)",
    )
    argon2_group.add_argument(
        "--argon2-parallelism",
        type=int,
        default=4,
        help="Argon2 parallelism factor (default: 4)",
    )
    argon2_group.add_argument(
        "--argon2-hash-len",
        type=int,
        default=32,
        help="Argon2 hash length in bytes (default: 32)",
    )
    argon2_group.add_argument(
        "--argon2-type",
        choices=["id", "i", "d"],
        default="id",
        help="Argon2 variant to use: id (recommended), i, or d",
    )
    argon2_group.add_argument(
        "--argon2-preset",
        choices=["low", "medium", "high", "paranoid"],
        help="Use predefined Argon2 parameters (overrides other Argon2 settings)",
    )

    # RandomX options
    randomx_group = subparser.add_argument_group("RandomX options")
    randomx_group.add_argument(
        "--enable-randomx",
        action="store_true",
        help="Enable RandomX key derivation (disabled by default, requires pyrx package)",
        default=False,
    )
    randomx_group.add_argument(
        "--randomx-rounds",
        type=int,
        default=0,
        help="Number of RandomX rounds (default when enabled: 10)",
    )
    randomx_group.add_argument(
        "--randomx-mode",
        choices=["light", "fast"],
        default="light",
        help="RandomX mode: light (256MB RAM) or fast (2GB RAM, default: light)",
    )
    randomx_group.add_argument(
        "--randomx-height",
        type=int,
        default=1,
        help="RandomX block height parameter (default: 1)",
    )
    randomx_group.add_argument(
        "--randomx-hash-len",
        type=int,
        default=32,
        help="RandomX output hash length in bytes (default: 32; minimum 32: a shorter output is warned about and refused by release 1.5.0)",
    )

    # PBKDF2 options
    pbkdf2_group = subparser.add_argument_group("PBKDF2 options")
    pbkdf2_group.add_argument(
        "--pbkdf2-iterations",
        type=int,
        default=0,
        help="PBKDF2 iterations of the sequential chain. Deprecated: 'encrypt' refuses the "
        "option; 'rekey --use-xor-composition' still applies it. The default key "
        "derivation never runs PBKDF2, and 'rekey' refuses the option there.",
    )

    # Balloon Hashing options
    balloon_group = subparser.add_argument_group("Balloon Hashing options")
    balloon_group.add_argument(
        "--enable-balloon",
        action="store_true",
        help="Enable Balloon Hashing KDF",
    )
    balloon_group.add_argument(
        "--balloon-time-cost",
        type=int,
        default=3,
        help="Time cost parameter for Balloon hashing - controls computational complexity. Higher values increase security but also processing time.",
    )
    balloon_group.add_argument(
        "--balloon-space-cost",
        type=int,
        default=65536,
        help="Space cost parameter for Balloon hashing in bytes - controls memory usage. Higher values increase security but require more memory.",
    )
    balloon_group.add_argument(
        "--balloon-parallelism",
        type=int,
        default=4,
        help="Parallelism parameter for Balloon hashing - controls number of parallel threads. Higher values can improve performance on multi-core systems.",
    )
    balloon_group.add_argument(
        "--balloon-rounds",
        type=int,
        default=0,
        help=(
            "Balloon rounds. The independent-XOR derivation (the default) runs Balloon once: the "
            "value defaults to 1 there and a value above 1 is refused (gitlab#337) - raise "
            "--balloon-time-cost instead. Only the sequential chain iterates it (default there: 10)"
        ),
    )
    balloon_group.add_argument(
        "--balloon-hash-len",
        type=int,
        default=32,
        help="Length of the final hash output in bytes for Balloon hashing.",
    )
    balloon_group.add_argument(
        "--use-balloon",
        action="store_true",
        help=argparse.SUPPRESS,  # Hidden legacy option
    )

    # HKDF options
    hkdf_group = subparser.add_argument_group(
        "HKDF Options", "Configure HMAC-based Key Derivation Function"
    )
    hkdf_group.add_argument(
        "--enable-hkdf",
        action="store_true",
        help="Enable HKDF key derivation",
        default=False,
    )
    hkdf_group.add_argument(
        "--hkdf-rounds",
        type=int,
        default=1,
        help=(
            "HKDF rounds (default: 1). The independent-XOR derivation (the default) runs HKDF "
            "once and refuses a value above 1 (gitlab#337); only the sequential chain iterates it"
        ),
    )
    hkdf_group.add_argument(
        "--hkdf-algorithm",
        choices=["sha224", "sha256", "sha384", "sha512"],
        default="sha256",
        help=(
            "Hash algorithm for HKDF (default: sha256). The independent-XOR derivation (the "
            "default) always uses HKDF-SHA256 and refuses another value (gitlab#387); only the "
            "sequential chain honours it"
        ),
    )
    hkdf_group.add_argument(
        "--hkdf-info",
        type=str,
        default="openssl_encrypt_hkdf",
        help="HKDF info string for context (default: openssl_encrypt_hkdf)",
    )


def _add_hidden_header_args(subparser):
    """Add the hidden ("whitened") file-format options shared by encrypt/decrypt.

    The hidden format makes the output indistinguishable from random by
    whitening the identifiable metadata header. Keyless mode is
    anti-fingerprinting only; supplying a second password enables keyed mode,
    which gives real metadata confidentiality.
    """
    group = subparser.add_argument_group("hidden format options")
    group.add_argument(
        "--hidden-header",
        action="store_true",
        help="Produce/expect the hidden (whitened) format that looks like random "
        "bytes. Keyless unless a second password is given; this flag is also "
        "what REQUESTS a second password, so $OPENSSL_ENCRYPT_SECOND_PASSWORD "
        "is read only when it (or --second-password-prompt) is present.",
    )
    group.add_argument(
        "--legacy-format",
        action="store_true",
        help="Force the legacy base64 metadata format (disable hidden-header "
        "handling, including auto-detection on decrypt).",
    )
    group.add_argument(
        "--second-password",
        metavar="PW",
        help="Second password enabling keyed hidden mode (real metadata "
        "confidentiality). DEPRECATED: visible in process list; prefer "
        "$OPENSSL_ENCRYPT_SECOND_PASSWORD, --second-password-fd or "
        "--second-password-prompt.",
    )
    group.add_argument(
        "--second-password-fd",
        type=int,
        metavar="FD",
        help="Read the second password from file descriptor FD.",
    )
    group.add_argument(
        "--second-password-prompt",
        action="store_true",
        help="Prompt interactively for the second password (keyed hidden mode). "
        "The prompt reads /dev/tty, so a GUI or CI caller should keep this "
        "flag (it is what REQUESTS keyed mode) and supply the value in "
        "$OPENSSL_ENCRYPT_SECOND_PASSWORD, which is read once then cleared.",
    )
    group.add_argument(
        "--no-second-password-prompt",
        action="store_true",
        help="Decrypt only: never prompt for a second password, even at an "
        "interactive terminal (stay silent on keyed/unreadable files).",
    )


_POLICY_LEVELS = ("minimal", "basic", "standard", "paranoid")


def _policy_level_choice(value: str) -> str:
    """argparse type for ``--password-policy`` that never echoes the token.

    A mis-ordered ``-p`` password would otherwise be printed back by the
    standard "invalid choice: '...'" message (same hazard the project avoids
    for ``--threshold``).
    """
    if value in _POLICY_LEVELS:
        return value
    raise argparse.ArgumentTypeError("expected one of: " + ", ".join(_POLICY_LEVELS))


def _policy_level_or_none(value: str) -> str:
    """Like :func:`_policy_level_choice` but also accepts ``none`` (report-only
    evaluation in check-password)."""
    if value == "none" or value in _POLICY_LEVELS:
        return value
    raise argparse.ArgumentTypeError("expected one of: none, " + ", ".join(_POLICY_LEVELS))


def _non_echoing_int(value: str) -> int:
    """``type=int`` for a policy minimum: positive, never echoing the token.

    Zero or a negative value would silently disable the check it configures.
    """
    try:
        parsed = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("expected a positive integer") from None
    if parsed < 1 or parsed > 100_000:
        raise argparse.ArgumentTypeError("expected a positive integer (1-100000)")
    return parsed


def _non_echoing_float(value: str) -> float:
    """``type=float`` for a policy minimum: finite and positive, never echoing."""
    import math

    try:
        parsed = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("expected a positive number") from None
    if not math.isfinite(parsed) or parsed <= 0 or parsed > 100_000:
        raise argparse.ArgumentTypeError("expected a positive number (finite)")
    return parsed


def _ignored_policy_level(value: str) -> str:
    """derive-password on the 1.4 line: any level 1.4.9 accepted, never echoing.

    The action never applied a password policy; release 1.4.9 accepted the
    option (including the former ``strict``) and ignored it (gitlab#401).
    """
    lowered = str(value).strip().lower()
    if lowered in ("none", "strict") or lowered in _POLICY_LEVELS:
        return lowered
    raise argparse.ArgumentTypeError("expected a password policy level")


def _ignored_int(value: str) -> int:
    """An ignored integer option: any integer, never echoing the token."""
    try:
        return int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("expected an integer") from None


def _ignored_float(value: str) -> float:
    """An ignored number option: any number, never echoing the token."""
    try:
        return float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("expected a number") from None


def _shred_passes_type(value: str) -> int:
    """``type=`` for ``--shred-passes``: an integer between 1 and 100 (gitlab#350).

    ``--shred-passes 0`` (or a negative value) used to be accepted and made
    ``secure_shred_file`` run zero overwrite passes before truncating and
    unlinking -- the data stayed recoverable while the run reported success.
    The upper bound stops a typo from turning the shred into a disk-burning
    loop (review); the sibling ``_non_echoing_int`` is bounded the same way.
    """
    try:
        parsed = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "expected an integer between 1 and 100 overwrite passes"
        ) from None
    if parsed < 1 or parsed > 100:
        raise argparse.ArgumentTypeError("must be between 1 and 100 overwrite passes")
    return parsed


def _add_password_policy_arguments(subparser, *, default: str = "standard") -> None:
    """Add the password-policy option group shared by encrypt and rekey.

    gitlab#322: the encrypt subparser declared ``--force-password`` but none
    of the policy options, and the compatibility layer then set the policy to
    ``none`` for it, so the default encrypt route never checked a password.
    ``none`` is deliberately not a choice: ``--force-password`` is the single,
    documented override (same reasoning as add-recovery, gitlab#149).

    Args:
        subparser: The subcommand parser to extend.
        default: Policy level applied when ``--password-policy`` is absent.
    """
    policy_group = subparser.add_argument_group("Password Policy")
    policy_group.add_argument(
        "--password-policy",
        default=default,
        type=_policy_level_choice,
        metavar="LEVEL",
        help=f"Password policy level to enforce: {', '.join(_POLICY_LEVELS)} "
        f"(default: {default}); --force-password accepts a password the policy refuses",
    )
    policy_group.add_argument(
        "--min-password-length",
        type=_non_echoing_int,
        metavar="N",
        help="Minimum password length (overrides policy level)",
    )
    policy_group.add_argument(
        "--min-password-entropy",
        type=_non_echoing_float,
        metavar="BITS",
        help="Minimum password entropy in bits (overrides policy level)",
    )
    policy_group.add_argument(
        "--strict-strength",
        action="store_true",
        help="Gate on the pattern-aware strength estimate instead of raw entropy",
    )
    policy_group.add_argument(
        "--disable-common-password-check",
        action="store_true",
        help="Disable checking against common password lists",
    )
    policy_group.add_argument(
        "--custom-password-list",
        help="Path to a custom common-password list (augments the built-in list)",
    )


def setup_encrypt_parser(subparser):
    """Set up arguments specific to the encrypt command."""
    # Get only algorithms available in 1.0.0
    all_algorithms = get_available_algorithms_1_0()

    # Build help text with deprecated warnings (only for 1.0.0 algorithms)
    algorithm_help_text = "Encryption algorithm to use:\n"
    if REGISTRY_AVAILABLE:
        algorithm_help_text += (
            "(Use 'list-algorithms' command to see available ciphers, KDFs, and hashes)\n\n"
        )
    for algo in sorted(all_algorithms):
        if algo == EncryptionAlgorithm.FERNET.value:
            description = "default, AES-128-CBC with authentication"
        elif algo == EncryptionAlgorithm.AES_GCM.value:
            description = "AES-256 in GCM mode, high security, widely trusted"
        elif algo == EncryptionAlgorithm.AES_GCM_SIV.value:
            description = "AES-256 in GCM-SIV mode, resistant to nonce reuse"
        elif algo == EncryptionAlgorithm.AES_OCB3.value:
            description = "AES-256 in OCB3 mode, faster than GCM (DEPRECATED)"
        elif algo == EncryptionAlgorithm.AES_SIV.value:
            description = "AES in SIV mode, synthetic IV"
        elif algo == EncryptionAlgorithm.CHACHA20_POLY1305.value:
            description = "modern AEAD cipher with 12-byte nonce"
        elif algo == EncryptionAlgorithm.XCHACHA20_POLY1305.value:
            description = "ChaCha20-Poly1305 with 24-byte nonce, safer for high-volume encryption"
        elif algo == EncryptionAlgorithm.CAMELLIA.value:
            description = "Camellia in CBC mode (DEPRECATED)"
        elif algo == EncryptionAlgorithm.ML_KEM_512_HYBRID.value:
            description = "post-quantum key exchange with AES-256-GCM, NIST level 1 (NIST FIPS 203)"
        elif algo == EncryptionAlgorithm.ML_KEM_768_HYBRID.value:
            description = "post-quantum key exchange with AES-256-GCM, NIST level 3 (NIST FIPS 203)"
        elif algo == EncryptionAlgorithm.ML_KEM_1024_HYBRID.value:
            description = "post-quantum key exchange with AES-256-GCM, NIST level 5 (NIST FIPS 203)"
        elif algo == EncryptionAlgorithm.KYBER512_HYBRID.value:
            description = "post-quantum key exchange with AES-256-GCM, NIST level 1 (DEPRECATED - use ml-kem-512-hybrid)"
        elif algo == EncryptionAlgorithm.KYBER768_HYBRID.value:
            description = "post-quantum key exchange with AES-256-GCM, NIST level 3 (DEPRECATED - use ml-kem-768-hybrid)"
        elif algo == EncryptionAlgorithm.KYBER1024_HYBRID.value:
            description = "post-quantum key exchange with AES-256-GCM, NIST level 5 (DEPRECATED - use ml-kem-1024-hybrid)"
        elif algo == "ml-kem-512-chacha20":
            description = "ML-KEM-512 with ChaCha20-Poly1305 (post-quantum)"
        elif algo == "ml-kem-768-chacha20":
            description = "ML-KEM-768 with ChaCha20-Poly1305 (post-quantum)"
        elif algo == "ml-kem-1024-chacha20":
            description = "ML-KEM-1024 with ChaCha20-Poly1305 (post-quantum)"
        elif algo == "hqc-128-hybrid":
            description = "HQC-128 hybrid mode (historical files only: encrypting is refused)"
        elif algo == "hqc-192-hybrid":
            description = "HQC-192 hybrid mode (historical files only: encrypting is refused)"
        elif algo == "hqc-256-hybrid":
            description = "HQC-256 hybrid mode (historical files only: encrypting is refused)"
        elif algo == EncryptionAlgorithm.THREEFISH_512.value:
            description = "Threefish-512 with Poly1305 (256-bit PQ security, high security)"
        elif algo == EncryptionAlgorithm.THREEFISH_1024.value:
            description = "Threefish-1024 with Poly1305 (512-bit PQ security, paranoid)"
        else:
            description = "encryption algorithm"
        algorithm_help_text += f"  {algo}: {description}\n"

    algorithm_help_text += (
        "\nWithout a key-derivation option the default profile applies: its key "
        "derivation, and its two-layer cascade (aes-256-gcm, then chacha20-poly1305) "
        "when no algorithm is given. An algorithm given here is used as it is; only "
        "'fernet' (the parser default) is still replaced by that cascade.\n"
    )
    subparser.add_argument(
        "--algorithm",
        type=str,
        action=ExplicitAlgorithmAction,  # gitlab#411: "given" is recorded by the parser
        # Note: choices validation removed to allow comma-separated algorithms for cascade mode
        # Validation is performed in CLI logic for both cascade and non-cascade modes
        default=EncryptionAlgorithm.FERNET.value,
        help=algorithm_help_text,
    )

    # Add extended algorithm help
    add_extended_algorithm_help(subparser)

    # Template selection group
    template_group = subparser.add_mutually_exclusive_group()
    template_group.add_argument(
        "--quick", action="store_true", help="Use quick but secure configuration"
    )
    template_group.add_argument(
        "--standard",
        action="store_true",
        help="Use standard security configuration (default). Its two-layer cascade "
        "(aes-256-gcm, then chacha20-poly1305) is used unless --algorithm names an "
        "algorithm other than 'fernet' (the parser default, which the cascade replaces).",
    )
    template_group.add_argument(
        "--paranoid", action="store_true", help="Use maximum security configuration"
    )

    # Add template argument
    subparser.add_argument(
        "-t",
        "--template",
        help="Specify a template name (built-in or from ./template directory)",
    )

    # Password options
    subparser.add_argument(
        "--password",
        "-p",
        help="Password (DEPRECATED: visible in process list. "
        "Use --password-file or OPENSSL_ENCRYPT_PASSWORD env var instead)",
    )
    subparser.add_argument(
        "--password-file",
        metavar="FILE",
        help="Read password from FILE (use '-' for stdin). "
        "Recommended over --password to avoid process list exposure",
    )
    subparser.add_argument(
        "--password-fd",
        type=int,
        metavar="FD",
        help="Read password from file descriptor FD",
    )
    subparser.add_argument(
        "--random",
        type=int,
        metavar="LENGTH",
        help="Generate a random password of specified length for encryption",
    )
    subparser.add_argument(
        "--random-password-out",
        metavar="PATH",
        help="Write the password generated by --random to PATH instead of "
        "displaying it. The file is created 0600 and the command refuses to "
        "overwrite an existing one. Required when stderr is not a terminal: "
        "the display is collapsed into stdout by 2>&1 and lands in scrollback "
        "and log files, and losing the password means losing the data.",
    )
    subparser.add_argument(
        "--force-password",
        action="store_true",
        help="Force acceptance of weak passwords (use with caution)",
    )
    # gitlab#322: the policy the password above is checked against.
    _add_password_policy_arguments(subparser)

    _add_hidden_header_args(subparser)

    # I/O options
    subparser.add_argument(
        "--input",
        "-i",
        required=True,
        help="Input file to encrypt",
    )
    subparser.add_argument(
        "--output",
        "-o",
        help="Output file (optional). An existing file other than the input is refused, "
        "not replaced.",
    )
    subparser.add_argument(
        "--armor",
        "-a",
        action="store_true",
        help="Write ASCII-armored (PEM-style Base64) output that is safe to "
        "paste into email, chat or YAML. decrypt auto-detects armored input.",
    )
    subparser.add_argument(
        "--overwrite",
        "-f",
        action="store_true",
        help="Overwrite the input file with the output",
    )
    subparser.add_argument(
        "--shred",
        "-s",
        action="store_true",
        help="Securely delete the original file after encryption",
    )
    subparser.add_argument(
        "--shred-passes",
        type=_shred_passes_type,
        default=3,
        help="Number of passes for secure deletion (default: 3)",
    )

    # Cascade encryption options
    cascade_group = subparser.add_argument_group("Cascade encryption (multi-layer)")
    cascade_group.description = (
        "Cascade encryption applies multiple cipher layers sequentially for defense-in-depth. "
        "Use presets or specify custom cipher chains with comma-separated algorithms."
    )

    cascade_group.add_argument(
        "--cascade",
        nargs="?",
        const=True,
        default=None,
        metavar="PRESET",
        help=(
            "Enable cascade encryption. Use with --algorithm for custom chain "
            "(e.g., --cascade --algorithm aes-256-gcm,chacha20-poly1305), "
            "or specify preset: 'standard' (AES+ChaCha), 'paranoia' (AES+ChaCha+Threefish)"
        ),
    )

    cascade_group.add_argument(
        "--cascade-hash",
        type=str,
        default="sha256",
        choices=[
            "sha256",
            "sha384",
            "sha512",
            "sha3-256",
            "sha3-384",
            "sha3-512",
            "blake2b",
            "blake2s",
        ],
        help="Hash function for HKDF key derivation in cascade mode (default: sha256)",
    )

    cascade_group.add_argument(
        "--no-diversity-check",
        action="store_true",
        help="Disable cipher diversity validation warnings",
    )

    cascade_group.add_argument(
        "--strict-diversity",
        action="store_true",
        help="Treat cipher diversity warnings as errors (abort on weak combinations)",
    )

    # Add shared hash/KDF arguments
    _add_hash_kdf_arguments(subparser)

    # Add keyring arguments
    _add_keyring_arguments(subparser)

    # PQC options for encryption
    pqc_group = subparser.add_argument_group("Post-Quantum Cryptography options")
    pqc_group.add_argument(
        "--pqc-keyfile",
        help="Path to save (with --pqc-gen-key) or load a post-quantum key file",
    )
    pqc_group.add_argument(
        "--pqc-gen-key",
        action="store_true",
        help="Generate a new post-quantum key pair and save it to --pqc-keyfile "
        "(the file is created 0600 and never overwritten)",
    )
    pqc_group.add_argument(
        "--pqc-store-key",
        action="store_true",
        help="Store the PQC private key in the encrypted file (anyone with the "
        "file password can then recover it)",
    )

    # Asymmetric encryption options
    asymmetric_group = subparser.add_argument_group(
        "Asymmetric Encryption (Post-Quantum Identity-Based)"
    )
    asymmetric_group.add_argument(
        "--for-identity",
        dest="for_identity",
        action="append",
        metavar="IDENTITY",
        help="Encrypt for recipient identity (can be specified multiple times for multiple recipients). "
        "Switches to asymmetric mode with post-quantum ML-KEM-768 key encapsulation. The content "
        "is always encrypted with AES-256-GCM in this mode; --algorithm and --encryption-data "
        "select nothing here.",
    )
    asymmetric_group.add_argument(
        "--sign-with",
        dest="sign_with",
        metavar="IDENTITY",
        help="Sign with sender identity (required for asymmetric mode). "
        "Uses post-quantum ML-DSA-65 digital signatures.",
    )
    asymmetric_group.add_argument(
        "--identity-store",
        dest="identity_store",
        metavar="PATH",
        # default=SUPPRESS, not None: argparse copies a subcommand's
        # whole namespace back over the parent's, so a default here
        # overwrote a --identity-store given BEFORE the command --
        # silently using the default store (gitlab#210). Same
        # dest-clobber as --quiet (gitlab#171) and --yes (gitlab#176).
        default=argparse.SUPPRESS,
        help="Path to identity store directory (overrides global --identity-store)",
    )
    asymmetric_group.add_argument(
        "--use-keyserver",
        action="store_true",
        help="Enable keyserver lookup for recipient keys (opt-in). "
        "Fetches public keys from configured keyserver if not found locally.",
    )
    # Feature #6: encrypt-to-self. Enabled by default so the sender can always
    # recover their own outbound files; --no-encrypt-to-self opts out.
    asymmetric_group.add_argument(
        "--encrypt-to-self",
        dest="encrypt_to_self",
        action="store_true",
        default=True,
        help="Also encrypt to the sender's own identity (--sign-with) so the "
        "sender can later decrypt their own outbound file. Enabled by default.",
    )
    asymmetric_group.add_argument(
        "--no-encrypt-to-self",
        dest="encrypt_to_self",
        action="store_false",
        help="Do not add the sender as a recipient (disable encrypt-to-self).",
    )

    # Keystore options
    keystore_group = subparser.add_argument_group("Keystore options")
    # gitlab#382: these used to be parsed into names nothing reads
    # (--keystore-path) or with another meaning than on the single-parser
    # form (--dual-encrypt-key took a value), so `encrypt --keystore-path K`
    # silently encrypted to a throw-away key that was stored nowhere.
    keystore_group.add_argument(
        "--keystore",
        "--keystore-path",
        dest="keystore",
        help="Path to the keystore file for PQC (ML-KEM) keys",
    )
    keystore_group.add_argument(
        "--keystore-password",
        help="Password for the keystore (will prompt if not provided)",
    )
    keystore_group.add_argument(
        "--keystore-password-file", help="File containing the keystore password"
    )
    keystore_group.add_argument("--key-id", help="ID of the key to use from keystore")
    keystore_group.add_argument(
        "--dual-encrypt-key",
        nargs="?",
        const=True,
        default=False,
        metavar="IGNORED",
        help="Use dual encryption for the keystore key (the file then needs both the "
        "keystore password and the file password). A value after the option is "
        "accepted for compatibility and ignored (with a note). At most 8 existing "
        "dual-encrypted keys are tried with the file password; when none opens, a "
        "new key is added on every run unless --key-id names one.",
    )
    keystore_group.add_argument(
        "--auto-generate-key",
        action="store_true",
        help="Explicitly request to generate and store a PQC key in the keystore "
        "(happens automatically for ML-KEM algorithms)",
    )
    keystore_group.add_argument(
        "--auto-create-keystore",
        action="store_true",
        help="Automatically create the keystore if it does not exist",
    )
    keystore_group.add_argument(
        "--encryption-data",
        action=ExplicitValueAction,  # gitlab#411: "given" is recorded
        choices=list(PQC_SUBPARSER_DATA_CIPHERS),  # gitlab#363: single definition in pqc.py
        help="Symmetric data cipher for post-quantum hybrid modes (default: aes-gcm). Not for "
        "--for-identity: encryption to a recipient always uses AES-256-GCM",
    )

    # Steganography options
    stego_group = subparser.add_argument_group("Steganography options")
    stego_group.add_argument(
        "--stego-hide",
        metavar="COVER_MEDIA",
        help="Hide encrypted data in cover media instead of writing to file (PNG, BMP, TIFF with 8-bit or 16-bit samples, lossless WEBP, FLAC, MP3). The result is read back before it is written, and nothing is written when the data does not come back. JPEG and WAV covers do not pass this check (data hidden in them could not be read back, gitlab#408), so hiding in them ends with that refusal; extraction is unchanged",
    )
    stego_group.add_argument(
        "--stego-method",
        choices=[
            "lsb",
            "adaptive",
            "f5",
            "outguess",
            "basic",
            "uniform",
            "distortion_comp",
            "multi_level",
        ],
        default="lsb",
        help="Steganographic method to use (default: lsb). For images (TIFF/PNG/BMP): lsb or adaptive. For audio (FLAC/MP3): lsb. f5, outguess and basic are the JPEG methods (hiding in JPEG covers does not pass the read-back check, see --stego-hide)",
    )
    stego_group.add_argument(
        "--stego-bits-per-channel",
        type=int,
        choices=[1, 2, 3],
        default=1,
        help="LSB bits per color channel for images or per sample for audio (default: 1)",
    )
    stego_group.add_argument(
        "--stego-password",
        help="Password for steganographic security (separate from encryption password)",
    )
    stego_group.add_argument(
        "--stego-randomize-pixels",
        action="store_true",
        help="Randomize pixel selection order (requires --stego-password)",
    )
    stego_group.add_argument(
        "--stego-decoy-data",
        action="store_true",
        help="Fill unused capacity with decoy data",
    )
    stego_group.add_argument(
        "--jpeg-quality",
        type=int,
        choices=range(70, 101),
        metavar="70-100",
        default=85,
        help="JPEG quality factor for steganography (default: 85)",
    )

    # HSM plugin arguments for hardware-bound key derivation
    hsm_group = subparser.add_argument_group("HSM Options", "Hardware Security Module integration")
    hsm_group.add_argument(
        "--hsm",
        metavar="PLUGIN",
        help="Enable HSM (Hardware Security Module) plugin for hardware-bound key derivation. "
        "Supported: 'yubikey' (Yubikey Challenge-Response, slots 1..2), "
        "'onlykey' (OnlyKey Challenge-Response, slots 1..12), "
        "'piv' (PIV/PKCS#11 token, see --hsm-pkcs11-lib/--hsm-piv-slot). "
        "The HSM adds a hardware-specific pepper to the key derivation, requiring the device "
        "for both encryption and decryption.",
    )
    hsm_group.add_argument(
        "--hsm-slot",
        type=int,
        metavar="SLOT",
        help="Manually specify the Challenge-Response slot. Valid range is plugin-specific: "
        "YubiKey 1..2, OnlyKey 1..12. "
        "If not specified, the plugin will auto-detect the configured slot.",
    )
    _add_piv_hsm_arguments(hsm_group)

    # Remote Pepper plugin arguments for remote pepper storage
    pepper_group = subparser.add_argument_group(
        "Remote Pepper Options", "Remote pepper server integration"
    )
    pepper_group.add_argument(
        "--pepper",
        action="store_true",
        help="Enable remote pepper storage. Auto-generates a unique pepper for this file, "
        "encrypts it with the file password, and stores it on the remote pepper server. "
        "Requires pepper plugin configuration at ~/.openssl_encrypt/plugins/pepper/config.json",
    )
    pepper_group.add_argument(
        "--pepper-name",
        metavar="NAME",
        help="Use an existing named pepper from the remote server instead of auto-generating. "
        "The pepper will be retrieved and decrypted with the file password.",
    )

    # Format version options
    format_group = subparser.add_argument_group("Format version options")
    format_group.add_argument(
        "--use-xor-composition",
        action="store_true",
        default=False,
        help="Enable XOR composition key derivation (format v10). "
        "When enabled, intermediate KDF outputs are XOR'd together for enhanced security. "
        "Compatible with 1.3 branch v8 format. "
        "Files encrypted with this flag require openssl_encrypt 1.3.5+ or 1.4+ to decrypt.",
    )
    format_group.add_argument(
        "--independent-xor",
        action="store_true",
        default=False,
        help="Enable independent XOR key derivation (format v11). "
        "Each algorithm processes the original password+salt independently (no chaining). "
        "Provides strongest-component security guarantee (robust XOR-combiner). "
        "Trade-off: Attackers can parallelize, but key is as strong as strongest algorithm. "
        "Mutually exclusive with --use-xor-composition. "
        "Files require openssl_encrypt 1.4.x+ to decrypt.",
    )

    # Integrity verification options
    integrity_group = subparser.add_argument_group("Integrity verification options")
    integrity_group.add_argument(
        "--integrity",
        action="store_true",
        help="Store metadata hash on remote integrity server for tamper detection. "
        "Requires integrity plugin configuration at ~/.openssl_encrypt/plugins/integrity/config.json",
    )

    # Streaming options (gitlab#404): the encrypt action reads these three,
    # but only the legacy single parser defined them, so the sub-command
    # refused them as unrecognized arguments.
    streaming_group = subparser.add_argument_group(
        "Streaming options", "Chunked encryption of large files"
    )
    streaming_group.add_argument(
        "--chunk-size",
        type=str,
        default=None,
        metavar="SIZE",
        help="Chunk size for streaming encryption (e.g. '512K', '1M', '4M'). "
        "Default: 1M. Only used for files above the streaming threshold.",
    )
    streaming_group.add_argument(
        "--no-streaming",
        action="store_true",
        help="Disable streaming mode and load the entire file into memory.",
    )
    streaming_group.add_argument(
        "--streaming-threshold",
        type=str,
        default=None,
        metavar="SIZE",
        help="File size from which streaming mode is used (e.g. '10M', '100M'). "
        "Default: 10M. Smaller files are encrypted in one piece.",
    )


def setup_decrypt_parser(subparser):
    """Set up arguments specific to the decrypt command."""
    # Password options
    subparser.add_argument(
        "--password",
        "-p",
        help="Password (DEPRECATED: visible in process list. "
        "Use --password-file or OPENSSL_ENCRYPT_PASSWORD env var instead)",
    )
    subparser.add_argument(
        "--password-file",
        metavar="FILE",
        help="Read password from FILE (use '-' for stdin). "
        "Recommended over --password to avoid process list exposure",
    )
    subparser.add_argument(
        "--password-fd",
        type=int,
        metavar="FD",
        help="Read password from file descriptor FD",
    )
    subparser.add_argument(
        "--force-password",
        action="store_true",
        help="Force acceptance of weak passwords (use with caution)",
    )

    _add_hidden_header_args(subparser)

    # I/O options
    subparser.add_argument(
        "--input",
        "-i",
        required=True,
        help="Input file to decrypt",
    )
    subparser.add_argument(
        "--output",
        "-o",
        help="Output file (optional). An existing regular file of your own is replaced, "
        "with a note; a link, a hard-linked file or another user's file is refused.",
    )
    subparser.add_argument(
        "--overwrite",
        "-f",
        action="store_true",
        help="Overwrite the input file with the output",
    )
    subparser.add_argument(
        "--shred",
        "-s",
        action="store_true",
        help="Securely delete the original file after decryption",
    )
    subparser.add_argument(
        "--shred-passes",
        type=_shred_passes_type,
        default=3,
        help="Number of passes for secure deletion (default: 3)",
    )

    # Display options
    subparser.add_argument(
        "--no-estimate",
        action="store_true",
        help="Suppress decryption time/memory estimation display (useful when you trust the file)",
    )
    subparser.add_argument(
        "--allow-high-kdf-cost",
        action="store_true",
        help="Permit decryption even when the file's key-derivation parameters "
        "would exceed the memory safety ceiling (a crafted file can otherwise "
        "OOM the host). Only use for files you trust.",
    )

    # PQC options for decryption
    # Keystore options (gitlab#382: a file encrypted to a keystore key could
    # be decrypted through the single-parser form only)
    keystore_group = subparser.add_argument_group("Keystore options")
    keystore_group.add_argument(
        "--keystore",
        "--keystore-path",
        dest="keystore",
        help="Path to the keystore file holding the PQC key",
    )
    keystore_group.add_argument(
        "--keystore-password",
        help="Password for the keystore (will prompt if not provided)",
    )
    keystore_group.add_argument(
        "--keystore-password-file", help="File containing the keystore password"
    )
    keystore_group.add_argument(
        "--key-id", help="ID of the keystore key (default: the ID recorded in the file)"
    )
    keystore_group.add_argument(
        "--dual-encrypt-key",
        action="store_true",
        help="The key is dual-encrypted (normally detected from the file)",
    )

    pqc_group = subparser.add_argument_group("Post-Quantum Cryptography options")
    pqc_group.add_argument("--pqc-keyfile", help="Path to load the PQC key file for decryption")
    pqc_group.add_argument(
        "--pqc-allow-mixed-operations",
        action="store_true",
        help="Allow files encrypted with classic algorithms to be decrypted using PQC settings",
    )

    # Asymmetric decryption options
    asymmetric_group = subparser.add_argument_group(
        "Asymmetric Decryption (Post-Quantum Identity-Based)"
    )
    asymmetric_group.add_argument(
        "--with-key",
        dest="key_identity",
        metavar="IDENTITY",
        help="Decrypt using this identity's private key (for asymmetric mode)",
    )
    # gitlab#215 item 1: naming a sender to verify AND skipping verification
    # contradict each other; the CLI used to accept the pair and silently
    # prefer --no-verify. Reject it structurally at the parser boundary.
    verify_mutex = asymmetric_group.add_mutually_exclusive_group()
    verify_mutex.add_argument(
        "--verify-from",
        dest="verify_from",
        metavar="IDENTITY",
        help="Verify signature from this sender identity. "
        "If not specified, will attempt to verify using sender info from metadata.",
    )
    verify_mutex.add_argument(
        "--no-verify",
        dest="skip_verification",
        action="store_true",
        help="Skip signature verification (DANGEROUS! Only use if you trust the source)",
    )
    asymmetric_group.add_argument(
        "--identity-store",
        dest="identity_store",
        metavar="PATH",
        # default=SUPPRESS, not None: argparse copies a subcommand's
        # whole namespace back over the parent's, so a default here
        # overwrote a --identity-store given BEFORE the command --
        # silently using the default store (gitlab#210). Same
        # dest-clobber as --quiet (gitlab#171) and --yes (gitlab#176).
        default=argparse.SUPPRESS,
        help="Path to identity store directory (overrides global --identity-store)",
    )

    # Steganography options
    stego_group = subparser.add_argument_group("Steganography options")
    stego_group.add_argument(
        "--stego-extract",
        action="store_true",
        help="Extract encrypted data from steganographic media (input must be stego image, audio, or video file)",
    )
    stego_group.add_argument(
        "--stego-method",
        choices=[
            "lsb",
            "adaptive",
            "f5",
            "outguess",
            "basic",
            "uniform",
            "distortion_comp",
            "multi_level",
        ],
        default="lsb",
        help="Steganographic method used for hiding (default: lsb). For JPEG: f5, outguess, or basic. For TIFF/PNG/BMP/WEBP: lsb or adaptive",
    )
    stego_group.add_argument(
        "--stego-bits-per-channel",
        type=int,
        choices=[1, 2, 3],
        default=1,
        help="LSB bits per color channel used (default: 1) - ignored for JPEG methods",
    )
    stego_group.add_argument(
        "--stego-password",
        help="Password for steganographic security (separate from encryption password)",
    )
    stego_group.add_argument(
        "--jpeg-quality",
        type=int,
        choices=range(70, 101),
        metavar="70-100",
        default=85,
        help="JPEG quality factor used for steganography (default: 85)",
    )

    # HSM plugin arguments for hardware-bound key derivation
    hsm_group = subparser.add_argument_group("HSM Options", "Hardware Security Module integration")
    hsm_group.add_argument(
        "--hsm",
        metavar="PLUGIN",
        help="Enable HSM (Hardware Security Module) plugin for hardware-bound key derivation. "
        "Supported: 'yubikey' (slots 1..2), 'onlykey' (slots 1..12), 'piv' (PIV/PKCS#11). "
        "Required if the file was encrypted with an HSM plugin.",
    )
    hsm_group.add_argument(
        "--hsm-slot",
        type=int,
        metavar="SLOT",
        help="Manually specify the Challenge-Response slot. Valid range is plugin-specific: "
        "YubiKey 1..2, OnlyKey 1..12. "
        "If not specified, the slot will be read from file metadata or auto-detected.",
    )
    _add_piv_hsm_arguments(hsm_group)

    # Integrity verification options
    integrity_group = subparser.add_argument_group("Integrity verification options")
    integrity_group.add_argument(
        "--verify-integrity",
        action="store_true",
        help="Verify metadata integrity with remote server before decryption. "
        "Protects against DoS attacks from tampered metadata with expensive hash/KDF parameters. "
        "Requires integrity plugin configuration at ~/.openssl_encrypt/plugins/integrity/config.json",
    )

    # Add keyring arguments
    _add_keyring_arguments(subparser)


def setup_rekey_parser(subparser):
    """Set up arguments specific to the rekey command."""
    # Get only algorithms available in 1.0.0
    all_algorithms = get_available_algorithms_1_0()

    # Old password options (for decryption)
    subparser.add_argument(
        "--password",
        "-p",
        help="Old password for decryption (DEPRECATED: visible in process list. "
        "Use --password-file or OPENSSL_ENCRYPT_PASSWORD env var instead)",
    )
    subparser.add_argument(
        "--password-file",
        metavar="FILE",
        help="Read old password from FILE (use '-' for stdin). "
        "Recommended over --password to avoid process list exposure",
    )
    subparser.add_argument(
        "--password-fd",
        type=int,
        metavar="FD",
        help="Read old password from file descriptor FD",
    )

    # New password options (for re-encryption)
    rekey_group = subparser.add_argument_group("Rekey Password Options")
    rekey_group.add_argument(
        "--rekey-password",
        help="New password for re-encryption (DEPRECATED: visible in process list. "
        "Use --rekey-password-file or OPENSSL_ENCRYPT_REKEY_PASSWORD env var instead)",
    )
    rekey_group.add_argument(
        "--rekey-password-file",
        metavar="FILE",
        help="Read new password from FILE (use '-' for stdin). "
        "Recommended over --rekey-password to avoid process list exposure",
    )
    rekey_group.add_argument(
        "--rekey-password-fd",
        type=int,
        metavar="FD",
        help="Read new password from file descriptor FD",
    )

    subparser.add_argument(
        "--force-password",
        action="store_true",
        help="Force acceptance of weak passwords (use with caution)",
    )

    # I/O options
    subparser.add_argument(
        "--input",
        "-i",
        required=True,
        help="Input encrypted file to rekey",
    )
    subparser.add_argument(
        "--output",
        "-o",
        help="Output file (optional, default: rekey in-place). An existing file other than "
        "the input is refused, not replaced.",
    )

    # Template selection group
    template_group = subparser.add_mutually_exclusive_group()
    template_group.add_argument(
        "--quick", action="store_true", help="Use quick but secure configuration"
    )
    template_group.add_argument(
        "--standard",
        action="store_true",
        help="Use standard security configuration (default). Its two-layer cascade "
        "(aes-256-gcm, then chacha20-poly1305) is used unless --algorithm names an "
        "algorithm other than 'fernet' (the parser default, which the cascade replaces).",
    )
    template_group.add_argument(
        "--paranoid", action="store_true", help="Use maximum security configuration"
    )

    # Add template argument
    subparser.add_argument(
        "-t",
        "--template",
        help="Specify a template name (built-in or from ./template directory)",
    )

    # Algorithm options (for re-encryption)
    subparser.add_argument(
        "--algorithm",
        type=str,
        action=ExplicitAlgorithmAction,  # gitlab#411
        default=None,
        help="New encryption algorithm. Given here it is used as it is, also with "
        "--standard or without any key-derivation option - except 'fernet', which a "
        "profile or template replaces as on encrypt (the cascade under the default "
        "profile and --standard, the template's cipher under --quick / --paranoid / "
        "--template; with a key-derivation option Fernet is written). Without it and without a "
        "key-derivation option the default profile decides: its two-layer cascade "
        "(aes-256-gcm, then chacha20-poly1305) and its key derivation are written, "
        "whatever the source used; with a key-derivation option the source's algorithm "
        "is kept. rekey writes symmetric files only: a post-quantum hybrid is refused "
        "as target, and a hybrid source needs an explicit --algorithm. "
        "Choices: " + ", ".join(sorted(all_algorithms)),
    )

    # Add extended algorithm help
    add_extended_algorithm_help(subparser)

    # Cascade encryption options
    cascade_group = subparser.add_argument_group("Cascade encryption (multi-layer)")
    cascade_group.add_argument(
        "--cascade",
        nargs="?",
        const=True,
        default=None,
        metavar="PRESET",
        help=(
            "Enable cascade encryption. Use with --algorithm for custom chain "
            "(e.g., --cascade --algorithm aes-256-gcm,chacha20-poly1305), "
            "or specify preset: 'standard' (AES+ChaCha), 'paranoia' (AES+ChaCha+Threefish). "
            "For rekey, --cascade without a preset and without a chain means 'standard'."
        ),
    )
    cascade_group.add_argument(
        "--cascade-hash",
        type=str,
        default="sha256",
        choices=[
            "sha256",
            "sha384",
            "sha512",
            "sha3-256",
            "sha3-384",
            "sha3-512",
            "blake2b",
            "blake2s",
        ],
        help="Hash function for HKDF key derivation in cascade mode (default: sha256)",
    )
    cascade_group.add_argument(
        "--no-diversity-check",
        action="store_true",
        help="Disable cipher diversity validation warnings",
    )
    cascade_group.add_argument(
        "--strict-diversity",
        action="store_true",
        help="Treat cipher diversity warnings as errors (abort on weak combinations)",
    )

    # Hash options
    hash_group = subparser.add_argument_group("Hash options")
    if REGISTRY_AVAILABLE:
        hash_group.description = "Hash algorithm configuration for re-encryption."

    hash_group.add_argument(
        "--kdf-rounds",
        type=int,
        default=0,
        help=(
            "Default number of rounds for all KDFs when enabled without specific rounds. Scrypt and Balloon "
            "take it only on the sequential chain: the default independent-XOR derivation runs "
            "them once (gitlab#337)"
        ),
    )
    hash_group.add_argument(
        "--sha512-rounds",
        type=int,
        nargs="?",
        const=1,
        default=0,
        help="Number of SHA-512 iterations (default: 1,000,000 if flag provided without value)",
    )
    hash_group.add_argument(
        "--sha384-rounds",
        type=int,
        nargs="?",
        const=1,
        default=0,
        help="Number of SHA-384 iterations",
    )
    hash_group.add_argument(
        "--sha256-rounds",
        type=int,
        nargs="?",
        const=1,
        default=0,
        help="Number of SHA-256 iterations",
    )
    hash_group.add_argument(
        "--sha224-rounds",
        type=int,
        nargs="?",
        const=1,
        default=0,
        help="Number of SHA-224 iterations",
    )
    hash_group.add_argument(
        "--sha3-256-rounds",
        type=int,
        nargs="?",
        const=1,
        default=0,
        help="Number of SHA3-256 iterations",
    )
    hash_group.add_argument(
        "--sha3-512-rounds",
        type=int,
        nargs="?",
        const=1,
        default=0,
        help="Number of SHA3-512 iterations",
    )
    hash_group.add_argument(
        "--sha3-384-rounds",
        type=int,
        nargs="?",
        const=1,
        default=0,
        help="Number of SHA3-384 iterations",
    )
    hash_group.add_argument(
        "--sha3-224-rounds",
        type=int,
        nargs="?",
        const=1,
        default=0,
        help="Number of SHA3-224 iterations",
    )
    hash_group.add_argument(
        "--blake2b-rounds",
        type=int,
        nargs="?",
        const=1,
        default=0,
        help="Number of BLAKE2b iterations",
    )
    hash_group.add_argument(
        "--blake3-rounds",
        type=int,
        nargs="?",
        const=1,
        default=0,
        help="Number of BLAKE3 iterations",
    )
    hash_group.add_argument(
        "--shake256-rounds",
        type=int,
        nargs="?",
        const=1,
        default=0,
        help="Number of SHAKE-256 iterations",
    )
    hash_group.add_argument(
        "--shake128-rounds",
        type=int,
        nargs="?",
        const=1,
        default=0,
        help="Number of SHAKE-128 iterations",
    )

    # Scrypt options
    scrypt_group = subparser.add_argument_group("Scrypt options")
    scrypt_group.add_argument(
        "--enable-scrypt", action="store_true", help="Use Scrypt password hashing"
    )
    scrypt_group.add_argument(
        "--scrypt-rounds",
        type=int,
        default=0,
        help=(
            "Scrypt rounds. The independent-XOR derivation (the default) runs scrypt once: the "
            "value defaults to 1 there and a value above 1 is refused (gitlab#337) - raise "
            "--scrypt-n instead. Only the sequential chain iterates it (default there: 10)"
        ),
    )
    scrypt_group.add_argument("--scrypt-n", type=int, help="Scrypt N parameter (CPU/memory cost)")
    scrypt_group.add_argument(
        "--scrypt-r", type=int, default=8, help="Scrypt r parameter (block size)"
    )
    scrypt_group.add_argument(
        "--scrypt-p",
        type=int,
        default=1,
        help="Scrypt p parameter (parallelization factor)",
    )

    # Argon2 options
    argon2_group = subparser.add_argument_group("Argon2 Options")
    argon2_group.add_argument(
        "--enable-argon2",
        action="store_true",
        default=False,
        help="Use Argon2 password hashing (requires argon2-cffi package)",
    )
    argon2_group.add_argument(
        "--argon2-rounds",
        type=int,
        default=0,
        help="Argon2 time cost parameter / rounds (default when enabled: 10)",
    )
    argon2_group.add_argument(
        "--argon2-time",
        type=int,
        default=3,
        help="Argon2 time cost parameter (default: 3)",
    )
    argon2_group.add_argument(
        "--argon2-memory",
        type=int,
        default=65536,
        help="Argon2 memory cost in KB (default: 65536 - 64MB)",
    )
    argon2_group.add_argument(
        "--argon2-parallelism",
        type=int,
        default=4,
        help="Argon2 parallelism factor (default: 4)",
    )
    argon2_group.add_argument(
        "--argon2-hash-len",
        type=int,
        default=32,
        help="Argon2 hash length in bytes (default: 32)",
    )
    argon2_group.add_argument(
        "--argon2-type",
        choices=["id", "i", "d"],
        default="id",
        help="Argon2 variant to use: id (recommended), i, or d",
    )
    argon2_group.add_argument(
        "--argon2-preset",
        choices=["low", "medium", "high", "paranoid"],
        help="Use predefined Argon2 parameters (overrides other Argon2 settings)",
    )

    # RandomX options
    randomx_group = subparser.add_argument_group("RandomX options")
    randomx_group.add_argument(
        "--enable-randomx",
        action="store_true",
        help="Enable RandomX key derivation (requires pyrx package)",
        default=False,
    )
    randomx_group.add_argument(
        "--randomx-rounds",
        type=int,
        default=0,
        help="Number of RandomX rounds (default when enabled: 10)",
    )
    randomx_group.add_argument(
        "--randomx-mode",
        choices=["light", "fast"],
        default="light",
        help="RandomX mode: light (256MB RAM) or fast (2GB RAM, default: light)",
    )
    randomx_group.add_argument(
        "--randomx-height",
        type=int,
        default=1,
        help="RandomX block height parameter (default: 1)",
    )
    randomx_group.add_argument(
        "--randomx-hash-len",
        type=int,
        default=32,
        help="RandomX output hash length in bytes (default: 32; minimum 32: a shorter output is warned about and refused by release 1.5.0)",
    )

    # PBKDF2 options
    pbkdf2_group = subparser.add_argument_group("PBKDF2 options")
    pbkdf2_group.add_argument(
        "--pbkdf2-iterations",
        type=int,
        default=0,
        help="PBKDF2 iterations of the sequential chain. Deprecated: 'encrypt' refuses the "
        "option; 'rekey --use-xor-composition' still applies it. The default key "
        "derivation never runs PBKDF2, and 'rekey' refuses the option there.",
    )

    # Balloon Hashing options
    balloon_group = subparser.add_argument_group("Balloon Hashing options")
    balloon_group.add_argument(
        "--enable-balloon",
        action="store_true",
        help="Enable Balloon Hashing KDF",
    )
    balloon_group.add_argument(
        "--balloon-time-cost",
        type=int,
        default=3,
        help="Time cost parameter for Balloon hashing (default: 3)",
    )
    balloon_group.add_argument(
        "--balloon-space-cost",
        type=int,
        default=65536,
        help="Space cost parameter for Balloon hashing in bytes (default: 65536)",
    )
    balloon_group.add_argument(
        "--balloon-parallelism",
        type=int,
        default=4,
        help="Parallelism parameter for Balloon hashing (default: 4)",
    )
    balloon_group.add_argument(
        "--balloon-rounds",
        type=int,
        default=0,
        help=(
            "Balloon rounds. The independent-XOR derivation (the default) runs Balloon once: the "
            "value defaults to 1 there and a value above 1 is refused (gitlab#337) - raise "
            "--balloon-time-cost instead. Only the sequential chain iterates it (default there: 10)"
        ),
    )
    balloon_group.add_argument(
        "--balloon-hash-len",
        type=int,
        default=32,
        help="Length of the final hash output in bytes for Balloon hashing",
    )
    balloon_group.add_argument(
        "--use-balloon",
        action="store_true",
        help=argparse.SUPPRESS,  # Hidden legacy option
    )

    # HKDF options
    hkdf_group = subparser.add_argument_group(
        "HKDF Options", "Configure HMAC-based Key Derivation Function"
    )
    hkdf_group.add_argument(
        "--enable-hkdf",
        action="store_true",
        help="Enable HKDF key derivation",
        default=False,
    )
    hkdf_group.add_argument(
        "--hkdf-rounds",
        type=int,
        default=1,
        help=(
            "HKDF rounds (default: 1). The independent-XOR derivation (the default) runs HKDF "
            "once and refuses a value above 1 (gitlab#337); only the sequential chain iterates it"
        ),
    )
    hkdf_group.add_argument(
        "--hkdf-algorithm",
        choices=["sha224", "sha256", "sha384", "sha512"],
        default="sha256",
        help=(
            "Hash algorithm for HKDF (default: sha256). The independent-XOR derivation (the "
            "default) always uses HKDF-SHA256 and refuses another value (gitlab#387); only the "
            "sequential chain honours it"
        ),
    )
    hkdf_group.add_argument(
        "--hkdf-info",
        type=str,
        default="openssl_encrypt_hkdf",
        help="HKDF info string for context (default: openssl_encrypt_hkdf)",
    )

    # Display options
    subparser.add_argument(
        "--no-estimate",
        action="store_true",
        help="Suppress decryption time/memory estimation display",
    )
    subparser.add_argument(
        "--allow-high-kdf-cost",
        action="store_true",
        help="Permit decryption even when the file's key-derivation parameters "
        "would exceed the memory safety ceiling (a crafted file can otherwise "
        "OOM the host). Only use for files you trust.",
    )
    subparser.add_argument(
        "--allow-drop-recovery",
        action="store_true",
        help="Confirm a rekey that re-encrypts an envelope file in full: the result "
        "does not carry the file's recovery slots (recovery codes, passphrases, "
        "shares). Without this flag such a rekey is refused; add new slots "
        "afterwards with add-recovery.",
    )
    subparser.add_argument(
        "--allow-drop-second-factor",
        action="store_true",
        help="Confirm a rekey of a file that is bound to a hardware token or a remote "
        "pepper without giving that factor again: the result opens with the new "
        "password alone. Without this flag such a rekey is refused; give --hsm (the "
        "token) or --pepper (a new pepper) instead to bind the new file to a factor.",
    )

    # HSM plugin arguments
    hsm_group = subparser.add_argument_group("HSM Options", "Hardware Security Module integration")
    hsm_group.add_argument(
        "--hsm",
        metavar="PLUGIN",
        help="Enable HSM plugin for hardware-bound key derivation. "
        "Supported: 'yubikey' (slots 1..2), 'onlykey' (slots 1..12), 'piv' (PIV/PKCS#11). "
        "Required if the file was encrypted with an HSM plugin.",
    )
    hsm_group.add_argument(
        "--hsm-slot",
        type=int,
        metavar="SLOT",
        help="Manually specify the Challenge-Response slot. " "YubiKey 1..2, OnlyKey 1..12.",
    )
    _add_piv_hsm_arguments(hsm_group)

    # Remote Pepper options
    pepper_group = subparser.add_argument_group(
        "Remote Pepper Options", "Remote pepper server integration"
    )
    pepper_group.add_argument(
        "--pepper",
        action="store_true",
        help="Bind the re-encrypted file to a NEW remote pepper, sealed under the new "
        "password and stored on the pepper server. This is how a file that has a "
        "remote pepper keeps one: its old pepper is sealed under the old password "
        "and cannot be taken over (it stays on the server).",
    )
    pepper_group.add_argument(
        "--pepper-name",
        metavar="NAME",
        help="Use an existing named pepper from the remote server. It has to be "
        "sealed under the NEW password; the pepper the file names is sealed under "
        "the old one and is refused here.",
    )

    # Format version options
    format_group = subparser.add_argument_group("Format version options")
    format_group.add_argument(
        "--use-xor-composition",
        action="store_true",
        default=False,
        help=(
            "Write the re-encrypted file on the sequential XOR chain (format 13), where "
            "scrypt/balloon/hkdf rounds are real loops. Without it a rekey with custom KDF "
            "options, --quick or --template keeps the source file's format and topology; "
            "the default, --standard and --paranoid templates write the latest format."
        ),
    )
    format_group.add_argument(
        "--independent-xor",
        action="store_true",
        default=False,
        help="Enable independent XOR key derivation (format v11). "
        "Provides strongest-component security guarantee (robust XOR-combiner).",
    )

    # Integrity options
    integrity_group = subparser.add_argument_group("Integrity options")
    integrity_group.add_argument(
        "--verify-integrity",
        action="store_true",
        help="Verify metadata integrity before decryption.",
    )
    integrity_group.add_argument(
        "--integrity",
        action="store_true",
        help="Store metadata hash on remote integrity server for re-encrypted file.",
    )

    # Password policy options
    # gitlab#322: the new password is validated against this policy (the
    # former group offered "strict", a level PasswordPolicy did not know, and
    # "none"; it was also never consulted).
    _add_password_policy_arguments(subparser)

    # Add keyring arguments
    _add_keyring_arguments(subparser)


def setup_shred_parser(subparser):
    """Set up arguments specific to the shred command."""
    subparser.add_argument(
        "--input",
        "-i",
        required=True,
        help="Input file or directory to shred (supports glob patterns)",
    )
    subparser.add_argument(
        "--shred-passes",
        type=_shred_passes_type,
        default=3,
        help="Number of passes for secure deletion (default: 3)",
    )
    subparser.add_argument(
        "--recursive",
        "-r",
        action="store_true",
        help="Shred a directory with its content. Without it an empty directory is removed "
        "and a directory that is not empty is refused.",
    )


def setup_check_password_parser(subparser):
    """Set up arguments specific to the check-password command.

    Read-only strength/policy report for a password supplied via ``-p``, the
    CRYPT_PASSWORD environment variable, piped on stdin, or an interactive
    prompt. Never writes, encrypts, or echoes the password.
    """
    subparser.add_argument(
        "--password",
        "-p",
        help="Password to check (DEPRECATED: visible in the process list and "
        "shell history. Prefer stdin, an interactive prompt, or CRYPT_PASSWORD)",
    )
    subparser.add_argument(
        "--password-policy",
        default="standard",
        type=_policy_level_or_none,
        metavar="LEVEL",
        help="Policy level to evaluate against: none, minimal, basic, standard, paranoid "
        "(default: standard; 'none' reports strength only). An invalid value is never "
        "echoed (gitlab#322): a mis-ordered password must not land in the error text",
    )
    subparser.add_argument(
        "--strict-strength",
        action="store_true",
        help="Gate the policy on the pattern-aware estimate instead of raw entropy",
    )
    subparser.add_argument(
        "--json",
        action="store_true",
        help="Emit the report as JSON on stdout (human report otherwise goes to stderr)",
    )


def setup_generate_password_parser(subparser):
    """Set up arguments specific to the generate-password command."""
    # The desktop GUI has emitted this since the Password Generator screen
    # landed; it never existed, so generation always exited 2 (gitlab#187).
    # SUPPRESS, not a False default: `json` is also a global option dest and
    # argparse copies the subcommand namespace back over the parent's.
    subparser.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit the generated password as JSON on stdout instead of the "
        "on-screen display (the password is the payload; it never goes to stderr)",
    )
    # gitlab#322: the generated password is checked against the policy (the
    # compat default used to be "none"); --force-password keeps a shorter
    # requested length.
    _add_password_policy_arguments(subparser)
    subparser.add_argument(
        "--force-password",
        action="store_true",
        help="Keep a requested length below the policy minimum (use with caution)",
    )
    subparser.add_argument(
        "length",
        type=int,
        nargs="?",
        default=32,
        help="Password length (default: 32, character-based mode only)",
    )
    subparser.add_argument(
        "--use-lowercase",
        action="store_true",
        help="Include lowercase letters (character-based mode)",
    )
    subparser.add_argument(
        "--use-uppercase",
        action="store_true",
        help="Include uppercase letters (character-based mode)",
    )
    subparser.add_argument(
        "--use-digits",
        action="store_true",
        help="Include digits (character-based mode)",
    )
    subparser.add_argument(
        "--use-special",
        action="store_true",
        help="Include special characters (character-based mode)",
    )

    # Diceware mode (mutually exclusive with character-based flags;
    # mutex is enforced at runtime in the handler, not by argparse, so
    # we can produce a more actionable error message than argparse's).
    dice_group = subparser.add_argument_group(
        "Diceware mode",
        "Generate a passphrase by drawing words from a wordlist "
        "(mutually exclusive with character-based generation).",
    )
    dice_group.add_argument(
        "--dice",
        action="store_true",
        help="Generate a Diceware-style passphrase instead of a " "character-based password",
    )
    dice_group.add_argument(
        "--dice-count",
        type=int,
        default=10,
        metavar="N",
        help="Number of words in the passphrase (default: 10, ~129 bits with "
        "the bundled EFF Large Wordlist)",
    )
    dice_group.add_argument(
        "--dice-sep",
        type=str,
        default="",
        metavar="SEP",
        help='Separator between words (default: "" for maximum compatibility '
        "with password fields that strip whitespace)",
    )
    dice_group.add_argument(
        "--dice-list",
        type=str,
        default=None,
        metavar="PATH",
        help="Path to a custom wordlist (default: bundled EFF Large Wordlist). "
        "Accepts both EFF format ('<dice>\\t<word>') and plain "
        "one-word-per-line.",
    )
    dice_group.add_argument(
        "--force-wordlist",
        action="store_true",
        help="Override the 1024-word minimum for custom wordlists "
        "(small lists are otherwise rejected because they yield "
        "less than 10 bits of entropy per word)",
    )


def setup_derive_password_parser(subparser):
    """Set up arguments specific to the derive-password command.

    This command derives a key from a password using configured hash/KDF
    algorithms and prints only the derived key to stdout. It does NOT
    register -i, -o, -a, or --cascade so argparse rejects them.
    """
    # Password options
    subparser.add_argument(
        "--password",
        "-p",
        help="Password (DEPRECATED: visible in process list. "
        "Use --password-file or OPENSSL_ENCRYPT_PASSWORD env var instead)",
    )
    subparser.add_argument(
        "--password-file",
        metavar="FILE",
        help="Read password from FILE (use '-' for stdin). "
        "Recommended over --password to avoid process list exposure",
    )
    subparser.add_argument(
        "--password-fd",
        type=int,
        metavar="FD",
        help="Read password from file descriptor FD",
    )
    subparser.add_argument(
        "--force-password",
        action="store_true",
        help="Force acceptance of weak passwords (use with caution)",
    )
    subparser.add_argument(
        "--confirm",
        action="store_true",
        help="Prompt for the password twice and verify they match. Recommended "
        "for derive-password since a typo would silently produce a wrong "
        "but valid-looking derived value with no way to detect the mistake "
        "until you try to reuse the output elsewhere.",
    )

    # HSM options — mirror the encrypt-side --hsm/--hsm-slot flags so a
    # hardware token can contribute a pepper to the derivation.
    hsm_group = subparser.add_argument_group(
        "HSM Options",
        "Mix a hardware-derived pepper into the KDF cascade. Reproducing "
        "the output then requires the same password, the same salt, AND "
        "the same secret loaded on the hardware token. derive-password uses the "
        "token's response as it is (not the HKDF-normalised pepper that "
        "encrypt records in a file), and neither the slot nor the device is "
        "stored anywhere: note them yourself. With several tokens connected, "
        "name one with --hsm-serial.",
    )
    hsm_group.add_argument(
        "--hsm",
        metavar="PLUGIN",
        help="Enable HSM (Hardware Security Module) plugin for hardware-bound "
        "key derivation. Supported: 'yubikey' (slots 1..2), 'onlykey' "
        "(slots 1..12), 'piv' (PIV/PKCS#11).",
    )
    hsm_group.add_argument(
        "--hsm-slot",
        type=int,
        metavar="SLOT",
        help="Manually specify the Challenge-Response slot (YubiKey 1..2, "
        "OnlyKey 1..12). If omitted, the plugin auto-detects the configured "
        "slot.",
    )
    _add_piv_hsm_arguments(hsm_group)

    # Salt options
    salt_group = subparser.add_argument_group("Salt options")
    salt_group.add_argument(
        "--salt",
        type=str,
        default=None,
        metavar="HEX",
        help="Hex-encoded salt for key derivation (for reproducibility). "
        "If not provided, a random salt is generated and printed to stderr.",
    )
    salt_group.add_argument(
        "--salt-length",
        type=int,
        default=16,
        metavar="BYTES",
        help="Length of random salt in bytes (default: 16). Only used when --salt is not provided.",
    )
    salt_group.add_argument(
        "--show-salt",
        action="store_true",
        help="Print the salt (hex) to stderr",
    )

    # Output format options
    output_group = subparser.add_argument_group("Output options")
    output_group.add_argument(
        "--output-format",
        choices=["hex", "base64", "raw"],
        default="hex",
        help="Output format for derived key (default: hex)",
    )
    output_group.add_argument(
        "--output-length",
        type=int,
        default=32,
        metavar="BYTES",
        help="Desired key length in bytes (default: 32)",
    )

    # Password policy options
    subparser.add_argument(
        "--password-policy",
        type=_ignored_policy_level,
        metavar="LEVEL",
        default="none",
        help="No effect in derive-password (accepted for command lines written for earlier "
        "releases; a warning is printed)",
    )
    # 1.4 line (gitlab#401): derive-password never applied a password policy;
    # release 1.4.9 accepted these three options with any value and ignored
    # them. They are still accepted and ignored - the action warns.
    subparser.add_argument(
        "--min-password-length",
        type=_ignored_int,
        default=None,
        help=argparse.SUPPRESS,
    )
    subparser.add_argument(
        "--min-password-entropy",
        type=_ignored_float,
        default=None,
        help=argparse.SUPPRESS,
    )
    subparser.add_argument(
        "--strict-strength",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    subparser.add_argument(
        "--disable-common-password-check",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    subparser.add_argument(
        "--custom-password-list",
        default=None,
        help=argparse.SUPPRESS,
    )

    # Shared hash/KDF arguments
    _add_hash_kdf_arguments(subparser)

    # Add keyring arguments
    _add_keyring_arguments(subparser)


def setup_armor_parser(subparser):
    """Set up arguments for the armor / dearmor transport-codec commands.

    Shared by both subcommands: ``armor`` wraps an existing encrypted file in
    a paste-safe PEM/Base64 envelope; ``dearmor`` recovers the raw binary form.
    Neither needs a password — armor is a pure, reversible transport transform.
    """
    subparser.add_argument(
        "--input",
        "-i",
        required=True,
        help="Input file (encrypted file to armor / armored file to dearmor)",
    )
    subparser.add_argument(
        "--output",
        "-o",
        help="Output file. Default: <input>.asc when armoring, or the input "
        "with a trailing .asc stripped (else <input>.bin) when dearmoring. "
        "Use '-' or /dev/stdout to write to stdout.",
    )
    subparser.add_argument(
        "--force",
        "-f",
        action="store_true",
        help="Overwrite the output file if it already exists",
    )


def setup_list_recovery_parser(subparser):
    """Set up arguments for the list-recovery command."""
    subparser.add_argument("--input", "-i", required=True, help="Encrypted file to inspect")
    subparser.add_argument(
        "--json",
        action="store_true",
        help="Emit the result as JSON on stdout (human output otherwise goes to stderr)",
    )


def setup_recover_parser(subparser):
    """Set up arguments for the recover command (decrypt via a recovery credential)."""
    subparser.add_argument("--input", "-i", required=True, help="Encrypted file to recover")
    subparser.add_argument("--output", "-o", required=True, help="Output (decrypted) file")
    subparser.add_argument(
        "--recovery-code",
        help="Recovery code to unlock the file (WARNING: visible in process "
        "list; prefer the OPENSSL_ENCRYPT_RECOVERY_CODE env var)",
    )
    subparser.add_argument(
        "--recovery-passphrase",
        action="store_true",
        help="Prompt for a recovery passphrase to unlock the file "
        "(or set OPENSSL_ENCRYPT_RECOVERY_PASSPHRASE to supply it non-interactively)",
    )
    subparser.add_argument(
        "--allow-high-kdf-cost",
        action="store_true",
        help="Permit a recovery whose key-derivation parameters (summed over the "
        "file's recovery-passphrase slots) exceed the time or memory safety "
        "ceiling. Only use for files you trust.",
    )
    subparser.add_argument(
        "--json",
        action="store_true",
        help="Emit the result as JSON on stdout (human output otherwise goes to stderr)",
    )
    # default=SUPPRESS, not False: argparse parses a subcommand into a fresh
    # namespace and copies every key back over the parent's, so a default here
    # would overwrite a --quiet that was given before the subcommand and
    # relocated to the front by preprocess_global_args (gitlab#171). SUPPRESS
    # leaves the key absent unless the flag is actually passed here.
    subparser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Suppress output",
    )


def setup_add_recovery_parser(subparser):
    """Set up arguments for the add-recovery command."""
    # A recovery slot is another wrapping of the same file key, so the file is
    # only as strong as its weakest slot. The passphrase is policy-checked
    # like a password, with the same escape hatch (gitlab#149).
    subparser.add_argument(
        "--force-password",
        action="store_true",
        help="Add a recovery passphrase that fails the password policy (not recommended)",
    )
    subparser.add_argument(
        "--password-policy",
        # "none" is deliberately absent: it would be a second, silent bypass
        # alongside --force-password, which the refusal message actually names.
        # One documented, auditable override is enough (gitlab#149 review).
        type=_policy_level_choice,
        metavar="LEVEL",
        default="standard",
        help="Policy level the new recovery passphrase must meet (default: standard)",
    )
    # gitlab#405: the options that adjust the level, as on encrypt and rekey
    # (the level alone was applied to a recovery passphrase before).
    subparser.add_argument(
        "--min-password-length",
        type=_non_echoing_int,
        metavar="N",
        help="Minimum recovery passphrase length (may only tighten the policy level)",
    )
    subparser.add_argument(
        "--min-password-entropy",
        type=_non_echoing_float,
        metavar="BITS",
        help="Minimum recovery passphrase entropy in bits (may only tighten the policy level)",
    )
    subparser.add_argument(
        "--strict-strength",
        action="store_true",
        help="Gate on the pattern-aware strength estimate instead of raw entropy",
    )
    subparser.add_argument(
        "--disable-common-password-check",
        action="store_true",
        help="Refused for recovery passphrases (it would weaken the check); --force-password is the one override",
    )
    subparser.add_argument(
        "--custom-password-list",
        help="Path to a custom common-password list (augments the built-in list)",
    )
    subparser.add_argument("--input", "-i", required=True, help="Existing envelope file")
    subparser.add_argument("--output", "-o", required=True, help="Output file with the new slot")
    subparser.add_argument("-p", "--password", help="Password to unlock the file")
    subparser.add_argument(
        "--recovery-code",
        help="Existing recovery code to unlock the file (instead of --password). "
        "WARNING: visible in process list; prefer the "
        "OPENSSL_ENCRYPT_RECOVERY_CODE env var",
    )
    subparser.add_argument(
        "--add-code", action="store_true", help="Add a freshly generated recovery code"
    )
    subparser.add_argument(
        "--add-passphrase",
        action="store_true",
        help="Add a recovery passphrase (prompted; or set "
        "OPENSSL_ENCRYPT_ADD_RECOVERY_PASSPHRASE to supply it non-interactively)",
    )
    subparser.add_argument(
        "--recovery-code-out",
        metavar="PATH",
        help="Write the generated recovery code to PATH, created 0600 and "
        "refused if it already exists. Required with --add-code --json: the "
        "code unwraps the file's key, so it is never written to stdout (the "
        "usual target of shell redirection) or stderr (terminal scrollback and "
        "GUI debug logs)",
    )
    subparser.add_argument(
        "--allow-high-kdf-cost",
        action="store_true",
        help="Permit unlocking even when the file's key-derivation parameters "
        "would exceed the memory safety ceiling (only for files you trust).",
    )
    subparser.add_argument(
        "--json",
        action="store_true",
        help="Emit the result as JSON on stdout (human output otherwise goes to stderr)",
    )
    # default=SUPPRESS, not False: argparse parses a subcommand into a fresh
    # namespace and copies every key back over the parent's, so a default here
    # would overwrite a --quiet that was given before the subcommand and
    # relocated to the front by preprocess_global_args (gitlab#171). SUPPRESS
    # leaves the key absent unless the flag is actually passed here.
    subparser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Suppress output",
    )


def setup_remove_recovery_parser(subparser):
    """Set up arguments for the remove-recovery command."""
    subparser.add_argument("--input", "-i", required=True, help="Existing envelope file")
    subparser.add_argument("--output", "-o", required=True, help="Output file without the slot")
    subparser.add_argument("--slot-id", required=True, help="Id of the recovery slot to remove")
    subparser.add_argument("-p", "--password", help="Password to unlock the file")
    subparser.add_argument(
        "--recovery-code",
        help="Recovery code to unlock the file (instead of --password). "
        "WARNING: visible in process list; prefer the "
        "OPENSSL_ENCRYPT_RECOVERY_CODE env var",
    )
    subparser.add_argument(
        "--allow-high-kdf-cost",
        action="store_true",
        help="Permit unlocking even when the file's key-derivation parameters "
        "would exceed the memory safety ceiling (only for files you trust).",
    )
    subparser.add_argument(
        "--json",
        action="store_true",
        help="Emit the result as JSON on stdout (human output otherwise goes to stderr)",
    )
    # default=SUPPRESS, not False: argparse parses a subcommand into a fresh
    # namespace and copies every key back over the parent's, so a default here
    # would overwrite a --quiet that was given before the subcommand and
    # relocated to the front by preprocess_global_args (gitlab#171). SUPPRESS
    # leaves the key absent unless the flag is actually passed here.
    subparser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Suppress output",
    )


def setup_simple_parser(subparser):
    """Set up arguments for simple commands (security-info, check-argon2, check-pqc, version)."""
    # These commands don't need any special arguments
    pass


def _add_json_flag(subparser):
    """Add the total-json ``--json`` flag (gitlab#268) to a converted command.

    Deliberately opt-in per command, NOT part of setup_simple_parser: a
    command that has no JSON emitter yet must keep REJECTING --json
    (fail-closed) instead of accepting and ignoring it.
    """
    subparser.add_argument(
        "--json",
        action="store_true",
        # SUPPRESS, not a False default: `json` is also a global option dest
        # and argparse copies the subcommand namespace back over the parent's
        # (same reasoning as the hand-written --json declarations above).
        default=argparse.SUPPRESS,
        help="Machine-readable JSON output on stdout (envelope: status/data)",
    )


def setup_analyze_security_parser(subparser):
    """Set up arguments for analyze-security command."""
    # Add only security-related arguments (no file I/O required)

    # Hash options
    hash_group = subparser.add_argument_group("Hash options")

    # SHA family arguments
    hash_group.add_argument(
        "--sha256-rounds",
        type=int,
        nargs="?",
        const=1000000,
        default=0,
        help="Number of SHA-256 iterations (default: 1,000,000 if flag provided without value)",
    )
    hash_group.add_argument(
        "--sha512-rounds",
        type=int,
        nargs="?",
        const=1000000,
        default=0,
        help="Number of SHA-512 iterations (default: 1,000,000 if flag provided without value)",
    )
    hash_group.add_argument(
        "--blake2b-rounds",
        type=int,
        nargs="?",
        const=1000000,
        default=0,
        help="Number of BLAKE2b iterations (default: 1,000,000 if flag provided without value)",
    )
    hash_group.add_argument(
        "--blake3-rounds",
        type=int,
        nargs="?",
        const=1000000,
        default=0,
        help="Number of BLAKE3 iterations (default: 1,000,000 if flag provided without value)",
    )

    # KDF options
    kdf_group = subparser.add_argument_group("Key Derivation Function options")

    # Argon2 options
    kdf_group.add_argument(
        "--enable-argon2",
        action="store_true",
        default=False,
        help="Enable Argon2 password hashing (requires argon2-cffi package)",
    )
    kdf_group.add_argument(
        "--argon2-rounds",
        type=int,
        default=0,
        help="Argon2 rounds/iterations (default when enabled: 10)",
    )
    kdf_group.add_argument(
        "--argon2-memory-cost",
        type=int,
        default=0,
        help="Argon2 memory cost in KB (default: 1048576 = 1GB)",
    )
    kdf_group.add_argument(
        "--argon2-time-cost",
        type=int,
        default=0,
        help="Argon2 time cost (iterations, default: 3)",
    )
    kdf_group.add_argument(
        "--argon2-parallelism",
        type=int,
        default=0,
        help="Argon2 parallelism (default: 4)",
    )

    # Scrypt options
    kdf_group.add_argument(
        "--scrypt-n",
        type=int,
        default=0,
        help="Scrypt N parameter (default: 16384)",
    )
    kdf_group.add_argument(
        "--scrypt-r",
        type=int,
        default=8,
        help="Scrypt r parameter (default: 8)",
    )
    kdf_group.add_argument(
        "--scrypt-p",
        type=int,
        default=1,
        help="Scrypt p parameter (default: 1)",
    )

    # PBKDF2 options
    kdf_group.add_argument(
        "--pbkdf2-rounds",
        type=int,
        default=0,
        help="PBKDF2 rounds (default: 100000)",
    )

    # Balloon options
    kdf_group.add_argument(
        "--balloon-space-cost",
        type=int,
        default=0,
        help="Balloon space cost (default: 16)",
    )
    kdf_group.add_argument(
        "--balloon-time-cost",
        type=int,
        default=0,
        help="Balloon time cost (default: 20)",
    )

    # HKDF options
    kdf_group.add_argument(
        "--hkdf-rounds",
        type=int,
        default=0,
        help=(
            "HKDF rounds (default: 1). The independent-XOR derivation (the default) runs HKDF "
            "once and refuses a value above 1 (gitlab#337); only the sequential chain iterates it"
        ),
    )
    kdf_group.add_argument(
        "--hkdf-hash-algorithm",
        choices=["sha256", "sha512", "sha224", "sha384"],
        default="sha256",
        help=(
            "Hash algorithm for HKDF (default: sha256). The independent-XOR derivation (the "
            "default) always uses HKDF-SHA256 and refuses another value (gitlab#387); only the "
            "sequential chain honours it"
        ),
    )

    # Encryption algorithm options
    algo_group = subparser.add_argument_group("Encryption algorithm options")
    algo_group.add_argument(
        "--encryption-data-algorithm",
        choices=[
            "aes-gcm",
            "aes-gcm-siv",
            "chacha20-poly1305",
            "xchacha20-poly1305",
            "aes-siv",
            "aes-ocb3",
            "fernet",
        ],
        default="aes-gcm",
        help="Data encryption algorithm (default: aes-gcm)",
    )

    # Post-quantum options
    pqc_group = subparser.add_argument_group("Post-quantum cryptography options")
    pqc_group.add_argument(
        "--pqc-algorithm",
        choices=[
            "none",
            "ml-kem-512",
            "ml-kem-768",
            "ml-kem-1024",
            "kyber-512",
            "kyber-768",
            "kyber-1024",
            "hqc-128",
            "hqc-192",
            "hqc-256",
        ],
        default="none",
        help="Post-quantum encryption algorithm (default: none)",
    )


def setup_analyze_config_parser(subparser):
    """Set up arguments specific to the analyze-config command"""
    # Add basic options but also add encryption/security options for analysis
    setup_analyze_security_parser(subparser)

    # Add analyze-config specific options
    subparser.add_argument(
        "--use-case",
        choices=["personal", "business", "compliance", "archival"],
        help="Specify use case for context-aware analysis:\n"
        "  personal   - Personal files and documents\n"
        "  business   - Business documents and sensitive data\n"
        "  compliance - Regulatory compliance requirements\n"
        "  archival   - Long-term storage with future-proofing",
    )

    subparser.add_argument(
        "--compliance-frameworks",
        # extend (not the default store): the GUI emits one flag per selection,
        # and a bare store kept only the last -- silently dropping frameworks
        # (gitlab#166 part 4). extend accumulates across repeats AND keeps the
        # space-separated form; each value is still choices-validated.
        action="extend",
        nargs="*",
        choices=["fips_140_2", "common_criteria", "nist_guidelines"],
        help="Check compliance with specific frameworks:\n"
        "  fips_140_2      - FIPS 140-2 requirements\n"
        "  common_criteria - Common Criteria standards\n"
        "  nist_guidelines - NIST cryptographic guidelines",
    )

    subparser.add_argument(
        "--output-format",
        choices=["text", "json"],
        default="text",
        help="Output format for analysis results (default: text)",
    )


def setup_template_parser(subparser):
    """Set up arguments specific to the template command"""
    # Create subparsers for template operations
    template_subparsers = subparser.add_subparsers(
        dest="template_action",
        help="Template management operations",
        metavar="operation",
    )

    # List templates
    list_parser = template_subparsers.add_parser("list", help="List available templates")
    # --json is the total-json alias for the pre-existing --format json
    # (gitlab#268); the emitted document keeps its frozen shape.
    list_parser.add_argument(
        "--json",
        action="store_true",
        help="Machine-readable JSON output on stdout (same document as --format json)",
    )
    list_parser.add_argument(
        "--use-case",
        choices=["personal", "business", "compliance", "archival"],
        help="Filter templates by use case",
    )
    list_parser.add_argument(
        "--format",
        choices=["table", "json"],
        default="table",
        help="Output format (default: table)",
    )

    # Create template
    create_parser = template_subparsers.add_parser(
        "create", help="Create new template from wizard configuration"
    )
    create_parser.add_argument("name", help="Template name")
    create_parser.add_argument("--description", default="", help="Template description")
    create_parser.add_argument(
        "--use-cases",
        nargs="*",
        choices=["personal", "business", "compliance", "archival"],
        help="Use cases this template is suitable for",
    )
    create_parser.add_argument(
        "--format",
        choices=["json", "yaml"],
        default="json",
        help="Template format (default: json)",
    )
    create_parser.add_argument(
        "--overwrite", action="store_true", help="Overwrite existing template"
    )

    # Analyze template
    analyze_parser = template_subparsers.add_parser(
        "analyze", help="Analyze template security and compatibility"
    )
    analyze_parser.add_argument("template", help="Template name or file path")
    analyze_parser.add_argument(
        "--use-case",
        choices=["personal", "business", "compliance", "archival"],
        help="Analyze for specific use case",
    )
    analyze_parser.add_argument(
        "--compliance-frameworks",
        nargs="*",
        choices=["fips_140_2", "common_criteria", "nist_guidelines"],
        help="Check compliance with frameworks",
    )

    # Compare templates
    compare_parser = template_subparsers.add_parser("compare", help="Compare two templates")
    compare_parser.add_argument("template1", help="First template name or file path")
    compare_parser.add_argument("template2", help="Second template name or file path")
    compare_parser.add_argument(
        "--format",
        choices=["table", "json"],
        default="table",
        help="Output format (default: table)",
    )

    # Recommend templates
    recommend_parser = template_subparsers.add_parser(
        "recommend", help="Get template recommendations for use case"
    )
    recommend_parser.add_argument(
        "use_case",
        choices=["personal", "business", "compliance", "archival"],
        help="Use case to recommend templates for",
    )
    recommend_parser.add_argument(
        "--max-results",
        type=int,
        default=3,
        help="Maximum number of recommendations (default: 3)",
    )

    # Delete template
    delete_parser = template_subparsers.add_parser("delete", help="Delete a template")
    delete_parser.add_argument("template", help="Template name or file path to delete")
    delete_parser.add_argument(
        "--force", action="store_true", help="Force deletion without confirmation"
    )


def setup_smart_recommendations_parser(subparser):
    """Set up arguments specific to the smart-recommendations command."""
    # Create subparsers for smart recommendations operations
    recs_subparsers = subparser.add_subparsers(
        dest="recommendations_action",
        help="Smart recommendations operations",
        metavar="operation",
    )

    # Get recommendations
    get_parser = recs_subparsers.add_parser("get", help="Get personalized recommendations")
    get_parser.add_argument(
        "--user-id",
        default="default",
        help="User ID for personalized recommendations (default: default)",
    )
    get_parser.add_argument(
        "--user-type",
        choices=["personal", "business", "developer", "compliance"],
        help="Type of user for context-aware recommendations",
    )
    get_parser.add_argument(
        "--experience-level",
        choices=["beginner", "intermediate", "advanced", "expert"],
        help="Experience level for appropriate recommendations",
    )
    get_parser.add_argument(
        "--use-cases",
        nargs="*",
        choices=["personal", "business", "compliance", "archival"],
        help="Primary use cases for targeted recommendations",
    )
    get_parser.add_argument(
        "--data-sensitivity",
        choices=["low", "medium", "high", "top_secret"],
        help="Data sensitivity level",
    )
    get_parser.add_argument(
        "--performance-priority",
        choices=["speed", "security", "balanced"],
        help="Performance priority for optimization recommendations",
    )
    get_parser.add_argument(
        "--compliance-requirements",
        nargs="*",
        choices=["fips_140_2", "common_criteria", "nist_guidelines"],
        help="Compliance frameworks to consider",
    )
    get_parser.add_argument(
        "--analyze-current",
        action="store_true",
        help="Analyze current configuration and provide improvement recommendations",
    )
    get_parser.add_argument(
        "--output-format",
        choices=["text", "json"],
        default="text",
        help="Output format for the recommendations (default: text). "
        "json emits the recommendation list on stdout for scripting/GUI use.",
    )

    # Profile management
    profile_parser = recs_subparsers.add_parser(
        "profile", help="Manage user profiles for personalized recommendations"
    )
    profile_parser.add_argument(
        "--user-id",
        default="default",
        help="User ID for profile operations (default: default)",
    )
    profile_group = profile_parser.add_mutually_exclusive_group(required=True)
    profile_group.add_argument(
        "--create", action="store_true", help="Create new user profile interactively"
    )
    profile_group.add_argument("--show", action="store_true", help="Show existing user profile")

    # Feedback system
    feedback_parser = recs_subparsers.add_parser(
        "feedback", help="Provide feedback on recommendations for learning"
    )
    feedback_parser.add_argument(
        "recommendation_id", help="ID of the recommendation to provide feedback on"
    )
    feedback_parser.add_argument(
        "accepted",
        type=bool,
        help="Whether the recommendation was accepted (True/False)",
    )
    feedback_parser.add_argument(
        "--user-id", default="default", help="User ID for feedback (default: default)"
    )
    feedback_parser.add_argument("--comment", help="Optional comment about the recommendation")

    # Quick recommendations
    quick_parser = recs_subparsers.add_parser(
        "quick", help="Get quick recommendations for immediate use"
    )
    quick_parser.add_argument(
        "use_case",
        choices=["personal", "business", "compliance", "archival"],
        help="Use case for quick recommendations",
    )
    quick_parser.add_argument(
        "--experience-level",
        choices=["beginner", "intermediate", "advanced", "expert"],
        default="intermediate",
        help="Experience level (default: intermediate)",
    )
    quick_parser.add_argument(
        "--output-format",
        choices=["text", "json"],
        default="text",
        help="Output format for the recommendations (default: text). "
        "json emits the recommendation list on stdout for scripting/GUI use.",
    )


def setup_plugin_parser(subparser):
    """Set up arguments for the 'plugin' management command (#66)."""

    def _add_store_arg(p):
        p.add_argument(
            "--trusted-keys-dir",
            dest="trusted_keys_dir",
            metavar="PATH",
            help="Trust-anchor store directory "
            "(default: ~/.openssl_encrypt/trusted_plugin_keys/)",
        )

    plugin_subparsers = subparser.add_subparsers(
        dest="plugin_action",
        help="Plugin management operations",
        metavar="operation",
    )

    sign_p = plugin_subparsers.add_parser(
        "sign", help="Sign a plugin file, writing a detached <plugin>.py.asc"
    )
    sign_p.add_argument(
        "--plugin-file", dest="plugin_file", required=True, help="Plugin .py file to sign"
    )
    sign_p.add_argument(
        "--signing-key",
        dest="signing_key",
        required=True,
        help="Signing key fingerprint/id (uses your default keyring; a "
        "hardware token or gpg-agent handles the private key)",
    )
    sign_p.add_argument(
        "--gpg-home",
        dest="gpg_home",
        help="Override GNUPGHOME for signing (advanced/testing)",
    )

    trust_p = plugin_subparsers.add_parser(
        "trust-key", help="Enroll an author's public key as a trusted signing anchor"
    )
    trust_p.add_argument(
        "--trust-key-file",
        dest="trust_key_file",
        required=True,
        help="Path to an ASCII-armored public key file",
    )
    trust_p.add_argument(
        "--trust-fingerprint",
        dest="trust_fingerprint",
        required=True,
        help="Fingerprint confirmed OUT OF BAND; enrollment fails on mismatch",
    )
    _add_store_arg(trust_p)

    list_keys_p = plugin_subparsers.add_parser("list-keys", help="List enrolled trust anchors")
    _add_store_arg(list_keys_p)

    # mTLS connection flags shared by the pepper/integrity `test` probes.
    def _add_mtls_args(p):
        p.add_argument("--url", required=True, help="Server base URL (https)")
        p.add_argument(
            "--client-cert",
            dest="client_cert",
            metavar="PATH",
            help="mTLS client certificate (PEM)",
        )
        p.add_argument(
            "--client-key", dest="client_key", metavar="PATH", help="mTLS client private key (PEM)"
        )
        p.add_argument(
            "--ca-cert",
            dest="ca_cert",
            metavar="PATH",
            help="CA certificate to verify the server (PEM)",
        )

    # ---- plugin pepper ... (gitlab#193) ----
    pepper_p = plugin_subparsers.add_parser(
        "pepper", help="Remote pepper management (list/test/TOTP/dead-man's switch)"
    )
    pepper_sub = pepper_p.add_subparsers(dest="pepper_action", metavar="operation")
    _add_mtls_args(pepper_sub.add_parser("test", help="Test connectivity/mTLS to a pepper server"))
    pepper_sub.add_parser("list", help="List stored peppers (JSON)")
    pepper_sub.add_parser("setup-totp", help="Begin TOTP 2FA enrolment (returns the secret + QR)")
    verify_totp_p = pepper_sub.add_parser(
        "verify-totp", help="Confirm TOTP enrolment and receive backup codes"
    )
    verify_totp_p.add_argument("--code", required=True, help="6-digit TOTP code")
    deadman_p = pepper_sub.add_parser(
        "configure-deadman", help="Enable/disable the pepper dead-man's switch"
    )
    deadman_grp = deadman_p.add_mutually_exclusive_group(required=True)
    deadman_grp.add_argument(
        "--enable",
        action="store_true",
        help="Enable the switch (requires --interval/--grace-period)",
    )
    deadman_grp.add_argument("--disable", action="store_true", help="Disable the switch")
    deadman_p.add_argument("--interval", type=int, metavar="DAYS", help="Check-in interval in days")
    deadman_p.add_argument(
        "--grace-period",
        dest="grace_period",
        type=int,
        metavar="DAYS",
        help="Grace period in days after the deadline",
    )

    # ---- plugin integrity ... (gitlab#194) ----
    integrity_p = plugin_subparsers.add_parser(
        "integrity", help="Remote file-integrity service (test/stats/verify)"
    )
    integrity_sub = integrity_p.add_subparsers(dest="integrity_action", metavar="operation")
    _add_mtls_args(
        integrity_sub.add_parser("test", help="Test connectivity/mTLS to an integrity server")
    )
    integrity_sub.add_parser("stats", help="Show verification statistics (JSON)")
    integrity_verify_p = integrity_sub.add_parser(
        "verify", help="Verify a file's stored hash (JSON)"
    )
    integrity_verify_p.add_argument(
        "--file-id", dest="file_id", required=True, help="File identifier"
    )
    integrity_verify_p.add_argument(
        "--metadata-hash",
        dest="metadata_hash",
        required=True,
        help="Current SHA-256 metadata hash (64 hex)",
    )


def setup_identity_parser(subparser):
    """Set up arguments for the identity command."""
    # Global identity store option
    subparser.add_argument(
        "--identity-store",
        dest="identity_store",
        metavar="PATH",
        # default=SUPPRESS, not None: argparse copies a subcommand's
        # whole namespace back over the parent's, so a default here
        # overwrote a --identity-store given BEFORE the command --
        # silently using the default store (gitlab#210). Same
        # dest-clobber as --quiet (gitlab#171) and --yes (gitlab#176).
        default=argparse.SUPPRESS,
        help="Path to identity store directory (default: ~/.openssl_encrypt/identities/)",
    )

    # Create subparsers for identity subcommands
    identity_subparsers = subparser.add_subparsers(
        dest="identity_action",
        help="Identity management operations",
        metavar="operation",
    )

    # Create identity
    create_parser = identity_subparsers.add_parser("create", help="Create new identity")
    create_parser.add_argument("--name", required=True, help="Identity name")
    create_parser.add_argument("--email", help="Email address (optional)")
    create_parser.add_argument(
        "--kem-algorithm",
        choices=["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"],
        default="ML-KEM-768",
        help="KEM algorithm (default: ML-KEM-768)",
    )
    create_parser.add_argument(
        "--sig-algorithm",
        choices=["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
        default="ML-DSA-65",
        help="Signature algorithm (default: ML-DSA-65)",
    )
    create_parser.add_argument(
        "--overwrite", action="store_true", help="Overwrite existing identity"
    )
    create_parser.add_argument(
        "--hsm",
        choices=[
            "none",
            "yubikey",
            "yubikey-only",
            "onlykey",
            "onlykey-only",
            "piv",
            "piv-only",
        ],
        default="none",
        help="HSM protection for private keys: "
        "'none' (default, password only), "
        "'yubikey' (password + Yubikey required, slots 1..2), "
        "'yubikey-only' (Yubikey only, no password), "
        "'onlykey' (password + OnlyKey required, slots 1..12), "
        "'onlykey-only' (OnlyKey only, no password), "
        "'piv' (password + PIV/PKCS#11 token; needs --hsm-pkcs11-lib), "
        "'piv-only' (PIV token only, no password)",
    )
    create_parser.add_argument(
        "--hsm-slot",
        type=int,
        help="HSM slot for Challenge-Response. "
        "YubiKey 1..2, OnlyKey 1..12. Default: auto-detect.",
    )
    # PIV/PKCS#11 args for --hsm piv / piv-only (gitlab#218). The PIV config
    # (module path, key slot, biometric flag) is persisted with the identity so
    # it can be unlocked later without re-supplying these flags.
    _add_piv_hsm_arguments(create_parser)
    create_parser.add_argument(
        "--no-touch",
        action="store_true",
        help="Suppress the interactive 'touch your device' PROMPT during "
        "Challenge-Response HSM operations. This does NOT change the device's "
        "touch policy -- that is configured on the device itself (e.g. `ykman "
        "otp chalresp --touch`); it only hides the reminder (gitlab#163).",
    )

    # List identities
    list_parser = identity_subparsers.add_parser("list", help="List all identities")
    list_parser.add_argument(
        "--include-contacts",
        action="store_true",
        default=True,
        help="Include contacts (default: True)",
    )
    # The desktop GUI has emitted this flag since gitlab#137; it never
    # existed, so GUI identity listing silently showed nothing (gitlab#183).
    # SUPPRESS, not the store_true default: `json` is also a global option
    # dest, and argparse copies the subcommand namespace back over the
    # parent's — a False default here would silently undo
    # `openssl-encrypt --json identity list`. cmd_list reads it with
    # getattr(args, "json", False), so absence is handled (gitlab#183).
    list_parser.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit identities as JSON on stdout (human report otherwise goes to stderr)",
    )

    # Show identity details
    show_parser = identity_subparsers.add_parser("show", help="Show identity details")
    _add_json_flag(show_parser)
    show_parser.add_argument("identity_name", help="Identity name to show")

    # Export public identity
    export_parser = identity_subparsers.add_parser("export", help="Export public identity")
    export_parser.add_argument("identity_name", help="Identity name to export")
    export_parser.add_argument("--output", "-o", help="Output file (default: <name>_public.json)")
    export_parser.add_argument("--overwrite", action="store_true", help="Overwrite existing file")

    # Import public identity
    import_parser = identity_subparsers.add_parser("import", help="Import public identity")
    import_source = import_parser.add_mutually_exclusive_group(required=True)
    import_source.add_argument("--file", help="JSON file to import")
    import_source.add_argument(
        "--data-stdin",
        action="store_true",
        help="Read the identity document from standard input instead of a "
        "file. Use this for documents already held in memory (the desktop "
        "GUI's paste field): argv is world-readable through /proc, which "
        "would expose both the contact metadata and anything pasted into the "
        "field by mistake.",
    )
    import_parser.add_argument(
        "--alias",
        help="Store the contact under this local name instead of the name "
        "carried in the document. A purely local label: the fingerprint, not "
        "the name, identifies the keys.",
    )
    import_parser.add_argument(
        "--overwrite", action="store_true", help="Overwrite existing identity"
    )
    import_parser.add_argument(
        "--allow-key-change",
        action="store_true",
        help="Accept a CHANGED key for an already-pinned identity (TOFU "
        "key-substitution). Required, in addition to --overwrite, to replace a "
        "contact's keys with different ones - only use after verifying the new "
        "fingerprint out of band.",
    )

    # Delete identity
    delete_parser = identity_subparsers.add_parser("delete", help="Delete identity")
    delete_parser.add_argument("identity_name", help="Identity name to delete")
    delete_parser.add_argument("--force", action="store_true", help="Skip confirmation")
    # A store written before gitlab#173 can hold one name as BOTH an own
    # identity and a contact. Removing both is the safe default -- leaving a
    # resolvable shadow is how the name gets silently substituted -- but the
    # user must be able to keep one: deleting the own identity destroys its
    # private keys, and deleting the contact drops its TOFU pin.
    delete_parser.add_argument(
        "--kind",
        choices=["own", "contact", "both"],
        default="both",
        help="Which entry to delete when a name exists as both (default: both)",
    )

    # Change password
    change_password_parser = identity_subparsers.add_parser(
        "change-password", help="Change identity passphrase"
    )
    change_password_parser.add_argument("identity_name", help="Identity name")


def setup_test_parser(subparser):
    """Set up arguments for the test command."""
    # Create subparsers for test subcommands
    test_subparsers = subparser.add_subparsers(
        dest="test_action", help="Test suite to run", metavar="test_type"
    )

    # Fuzz testing
    fuzz_parser = test_subparsers.add_parser("fuzz", help="Run fuzzing tests")
    fuzz_parser.add_argument("--iterations", type=int, default=5, help="Number of test iterations")
    fuzz_parser.add_argument("--algorithm", help="Test specific algorithm")
    fuzz_parser.add_argument("--seed", type=int, help="Random seed for reproducible tests")

    # Side-channel testing
    sidechannel_parser = test_subparsers.add_parser(
        "side-channel", help="Run side-channel resistance tests"
    )
    sidechannel_parser.add_argument("--algorithm", help="Test specific algorithm")
    sidechannel_parser.add_argument(
        "--timing-threshold",
        type=float,
        default=20.0,
        help="Timing difference threshold percentage (default: 20.0)",
    )

    # Known-Answer Tests
    kat_parser = test_subparsers.add_parser("kat", help="Run Known-Answer Tests")
    kat_parser.add_argument(
        "--test-category",
        choices=["hash", "hmac", "kdf", "encryption", "all"],
        default="all",
        help="Category of tests to run",
    )

    # Benchmark testing
    benchmark_parser = test_subparsers.add_parser("benchmark", help="Run performance benchmarks")
    benchmark_parser.add_argument("--algorithms", nargs="+", help="Algorithms to benchmark")
    benchmark_parser.add_argument(
        "--file-sizes", nargs="+", type=int, help="File sizes to test (in bytes)"
    )
    benchmark_parser.add_argument(
        "--iterations", type=int, default=3, help="Number of benchmark iterations"
    )
    benchmark_parser.add_argument(
        "--save-baseline",
        action="store_true",
        help="Save results as baseline for regression detection",
    )

    # Memory testing
    memory_parser = test_subparsers.add_parser("memory", help="Run memory safety tests")
    memory_parser.add_argument(
        "--test-iterations",
        type=int,
        default=10,
        help="Number of memory test iterations",
    )
    memory_parser.add_argument(
        "--leak-threshold", type=float, default=1.0, help="Memory leak threshold in MB"
    )

    # Run all tests
    all_parser = test_subparsers.add_parser("all", help="Run all test suites")
    all_parser.add_argument("--parallel", action="store_true", help="Run test suites in parallel")
    all_parser.add_argument("--max-workers", type=int, default=3, help="Maximum parallel workers")

    # Common test arguments
    for parser in [
        fuzz_parser,
        sidechannel_parser,
        kat_parser,
        benchmark_parser,
        memory_parser,
        all_parser,
    ]:
        parser.add_argument(
            "--output-dir", help="Directory for test reports (default: test_reports)"
        )
        parser.add_argument(
            "--output-format",
            nargs="+",
            choices=["json", "html", "text"],
            default=["json", "html"],
            help="Output format(s) for test reports",
        )
        parser.add_argument(
            "--quiet",
            action="store_true",
            default=argparse.SUPPRESS,
            help="Suppress test progress output",
        )


def setup_list_algorithms_parser(subparser):
    """Set up arguments for list-algorithms command (registry-based)."""
    subparser.add_argument(
        "--category",
        choices=["ciphers", "hashes", "kdfs", "kems", "signatures", "all"],
        default="all",
        help="Algorithm category to list (default: all)",
    )
    subparser.add_argument(
        "--format",
        choices=["simple", "detailed"],
        default="detailed",
        help="Output format (default: detailed)",
    )
    subparser.add_argument(
        "--check",
        action="store_true",
        help="Exit with status 1 if any supported algorithm is unavailable in this "
        "environment (lists the missing package and install step for each). "
        "File-independent: validates a fresh installation.",
    )


def setup_hsm_parser(subparser):
    """Set up arguments for the hsm (Hardware Security Module) command."""
    hsm_subparsers = subparser.add_subparsers(
        dest="hsm_action",
        help="HSM management action",
        required=True,
    )

    # FIDO2 registration subcommand
    fido2_register_parser = hsm_subparsers.add_parser(
        "fido2-register",
        help="Register new FIDO2 credential for hardware-bound encryption",
    )
    fido2_register_parser.add_argument(
        "--description",
        "-d",
        help="Human-readable description for the security key (e.g., 'YubiKey 5 NFC')",
    )
    fido2_register_parser.add_argument(
        "--backup",
        action="store_true",
        help="Register as backup credential (primary must already exist)",
    )
    fido2_register_parser.add_argument(
        "--rp-id",
        help="Custom Relying Party ID (default: openssl-encrypt.local)",
    )

    # FIDO2 status subcommand
    fido2_status_parser = hsm_subparsers.add_parser(
        "fido2-status",
        help="Show FIDO2 registration status and list registered credentials",
    )
    _add_json_flag(fido2_status_parser)
    fido2_status_parser.add_argument(
        "--rp-id",
        help="Custom Relying Party ID (default: openssl-encrypt.local)",
    )

    # FIDO2 test subcommand
    fido2_test_parser = hsm_subparsers.add_parser(
        "fido2-test", help="Test FIDO2 pepper derivation with a random salt"
    )
    fido2_test_parser.add_argument(
        "--rp-id",
        help="Custom Relying Party ID (default: openssl-encrypt.local)",
    )

    # FIDO2 list devices subcommand
    hsm_subparsers.add_parser(
        "fido2-list", help="List connected FIDO2 devices and their capabilities"
    )

    # OnlyKey list devices subcommand
    hsm_subparsers.add_parser(
        "onlykey-list",
        help="List connected OnlyKey devices (USB VID 0x1d50:0x60fc)",
    )

    # OnlyKey test subcommand
    onlykey_test_parser = hsm_subparsers.add_parser(
        "onlykey-test",
        help="Test OnlyKey Challenge-Response pepper derivation with a random salt",
    )
    onlykey_test_parser.add_argument(
        "--hsm-slot",
        type=int,
        metavar="N",
        help="OnlyKey Challenge-Response slot to test (1..12); default: auto-detect",
    )

    # FIDO2 unregister subcommand
    fido2_unregister_parser = hsm_subparsers.add_parser(
        "fido2-unregister", help="Remove FIDO2 credential registration"
    )
    fido2_unregister_parser.add_argument(
        "--credential-id",
        "-c",
        help="Specific credential ID to remove (e.g., 'primary', 'backup-1')",
    )
    fido2_unregister_parser.add_argument(
        "--all",
        dest="remove_all",
        action="store_true",
        help="Remove all registered credentials",
    )
    fido2_unregister_parser.add_argument(
        "--rp-id",
        help="Custom Relying Party ID (default: openssl-encrypt.local)",
    )
    # default=SUPPRESS, not False: argparse parses a subcommand into a fresh
    # namespace and copies every key back over the parent's, so a default here
    # would overwrite a --yes given before the subcommand and relocated to the
    # front by preprocess_global_args. Same dest-clobber --quiet hit in
    # gitlab#171; --yes could not join TRULY_GLOBAL_FLAGS until this was fixed
    # (gitlab#176).
    fido2_unregister_parser.add_argument(
        "--yes",
        "-y",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Skip confirmation prompt",
    )


def setup_keyserver_parser(subparser):
    """Set up arguments for the keyserver command."""
    keyserver_subparsers = subparser.add_subparsers(
        dest="keyserver_action",
        help="Keyserver management action",
        required=True,
    )

    # Enable subcommand
    keyserver_subparsers.add_parser("enable", help="Enable keyserver plugin (opt-in)")

    # Disable subcommand
    keyserver_subparsers.add_parser("disable", help="Disable keyserver plugin")

    # Status subcommand
    keyserver_status_parser = keyserver_subparsers.add_parser(
        "status", help="Show keyserver status and configuration"
    )
    _add_json_flag(keyserver_status_parser)

    # Register subcommand (no auth required)
    register_parser = keyserver_subparsers.add_parser(
        "register", help="Register with keyserver and obtain API token"
    )
    register_parser.add_argument(
        "--server",
        help="Specific keyserver URL to register with (default: first configured server)",
    )
    register_parser.add_argument(
        "--email",
        help="Register with email confirmation (sends verification link)",
    )

    # Login subcommand (exchange client_id for JWT tokens)
    login_parser = keyserver_subparsers.add_parser(
        "login", help="Login with client ID to obtain API tokens"
    )
    login_parser.add_argument("client_id", help="Client ID from registration email")
    login_parser.add_argument(
        "--server",
        help="Specific keyserver URL to login to (default: first configured server)",
    )
    # gitlab#374: the account password is read from a file or prompted for;
    # it is never taken from argv and never stored without --remember-password.
    login_parser.add_argument(
        "--password-file",
        dest="keyserver_password_file",
        metavar="PATH",
        help="Read the account password from PATH (first line). Without it, the stored "
        "refresh token is used, then a stored password, then an interactive prompt.",
    )
    login_parser.add_argument(
        "--remember-password",
        dest="remember_password",
        action="store_true",
        # gitlab#377: the flag is re-decided on every login; its absence means
        # "forget", so a password left behind by an older build does not
        # outlive the next login.
        help="Store the account password (owner-only file) for later logins. Default: off. "
        "Decided anew on every login: without this flag a previously stored password is "
        "removed after a successful password login, even when this login used it. A login "
        "served from the stored refresh token verifies no password and leaves it unchanged.",
    )

    # Search subcommand (public, no auth)
    search_parser = keyserver_subparsers.add_parser(
        "search", help="Search for public key on keyserver"
    )
    search_parser.add_argument("identifier", help="Fingerprint, name, or email to search for")
    search_parser.add_argument("--json", action="store_true", help="Output in JSON format")

    # Import subcommand (public, no auth)
    import_parser = keyserver_subparsers.add_parser(
        "import", help="Import public key from keyserver to local store"
    )
    import_parser.add_argument("identifier", help="Fingerprint, name, or email to import")

    # Upload subcommand (requires API token)
    upload_parser = keyserver_subparsers.add_parser(
        "upload", help="Upload public key to keyserver (requires API token)"
    )
    upload_parser.add_argument("identity_name", help="Name of identity to upload")

    # Revoke subcommand (requires API token)
    revoke_parser = keyserver_subparsers.add_parser(
        "revoke", help="Revoke key on keyserver (requires API token)"
    )
    revoke_parser.add_argument("fingerprint", help="Fingerprint of key to revoke")

    # Token management subcommands
    set_token_parser = keyserver_subparsers.add_parser(
        "set-token", help="Set API token for uploads (stored securely)"
    )
    set_token_parser.add_argument("token", help="API token (Bearer token)")

    keyserver_subparsers.add_parser("show-token", help="Show current API token (masked)")

    keyserver_subparsers.add_parser(
        "clear-token",
        help="Delete the API access token only (use 'logout' to remove everything)",
    )

    # gitlab#377: a real logout -- access token, refresh token and (by
    # default) the stored account password; the only CLI path that reaches
    # clear_refresh_token() / clear_password().
    logout_parser = keyserver_subparsers.add_parser(
        "logout",
        help="Remove the stored access token, refresh token and account password",
    )
    logout_parser.add_argument(
        "--keep-password",
        dest="keep_password",
        action="store_true",
        help="Keep the stored account password (if any); remove only the tokens.",
    )
    _add_json_flag(logout_parser)

    # Cache management
    cache_clear_parser = keyserver_subparsers.add_parser(
        "cache-clear", help="Clear local keyserver cache"
    )
    cache_clear_parser.add_argument("--force", action="store_true", help="Skip confirmation prompt")

    keyserver_cache_stats_parser = keyserver_subparsers.add_parser(
        "cache-stats", help="Show cache statistics"
    )
    _add_json_flag(keyserver_cache_stats_parser)


def setup_telemetry_parser(subparser):
    """Set up arguments for the telemetry command."""
    telemetry_subparsers = subparser.add_subparsers(
        dest="telemetry_action",
        help="Telemetry management action",
        required=True,
    )

    # Status subcommand
    telemetry_status_parser = telemetry_subparsers.add_parser(
        "status", help="Show telemetry status and statistics"
    )
    telemetry_status_parser.add_argument(
        "--json",
        action="store_true",
        help="Emit the status as JSON on stdout (human report stays on stderr)",
    )

    # Show pending events subcommand
    show_pending_parser = telemetry_subparsers.add_parser(
        "show-pending", help="Show pending telemetry events (transparency)"
    )
    show_pending_parser.add_argument("--json", action="store_true", help="Output in JSON format")
    show_pending_parser.add_argument(
        "--limit",
        type=int,
        default=100,
        help="Maximum number of events to show (default: 100)",
    )

    # Flush subcommand
    telemetry_subparsers.add_parser("flush", help="Upload all pending events immediately")

    # Clear subcommand
    clear_parser = telemetry_subparsers.add_parser(
        "clear", help="Delete all pending events without uploading"
    )
    clear_parser.add_argument("--force", action="store_true", help="Skip confirmation prompt")

    # Opt-out subcommand
    opt_out_parser = telemetry_subparsers.add_parser(
        "opt-out", help="Completely disable telemetry and delete all data"
    )
    opt_out_parser.add_argument("--force", action="store_true", help="Skip confirmation prompt")


def setup_sign_parser(subparser):
    """Set up arguments for the sign command (detached file signature)."""
    subparser.add_argument(
        "--input",
        "-i",
        required=True,
        help="File to sign",
    )
    subparser.add_argument(
        "--output",
        "-o",
        help="Detached signature file (default: <input>.sig)",
    )
    subparser.add_argument(
        "--sign-with",
        dest="sign_with",
        metavar="IDENTITY",
        required=True,
        help="Signer identity (an own identity holding a private signing key). "
        "Its passphrase is prompted for on /dev/tty; a GUI or CI caller should "
        "set $OPENSSL_ENCRYPT_SIGNER_PASSPHRASE instead, which is read once "
        "and then cleared from the environment.",
    )
    subparser.add_argument(
        "--no-armor",
        dest="armor",
        action="store_false",
        default=True,
        help="Write the signature as raw JSON instead of ASCII armor (default: armored)",
    )
    subparser.add_argument(
        "--identity-store",
        dest="identity_store",
        metavar="PATH",
        # default=SUPPRESS, not None: argparse copies a subcommand's
        # whole namespace back over the parent's, so a default here
        # overwrote a --identity-store given BEFORE the command --
        # silently using the default store (gitlab#210). Same
        # dest-clobber as --quiet (gitlab#171) and --yes (gitlab#176).
        default=argparse.SUPPRESS,
        help="Path to identity store directory (overrides global --identity-store)",
    )


def setup_verify_signature_parser(subparser):
    """Set up arguments for the verify-signature command."""
    subparser.add_argument(
        "--input",
        "-i",
        required=True,
        help="File whose detached signature to verify",
    )
    subparser.add_argument(
        "--signature",
        "-s",
        help="Detached signature file (default: <input>.sig)",
    )
    subparser.add_argument(
        "--signer",
        dest="signer",
        metavar="IDENTITY",
        help="Pin the expected signer identity by name (optional; otherwise the "
        "signer is resolved from the signature's fingerprint in your identity store)",
    )
    subparser.add_argument(
        "--identity-store",
        dest="identity_store",
        metavar="PATH",
        # default=SUPPRESS, not None: argparse copies a subcommand's
        # whole namespace back over the parent's, so a default here
        # overwrote a --identity-store given BEFORE the command --
        # silently using the default store (gitlab#210). Same
        # dest-clobber as --quiet (gitlab#171) and --yes (gitlab#176).
        default=argparse.SUPPRESS,
        help="Path to identity store directory (overrides global --identity-store)",
    )
    subparser.add_argument(
        "--json",
        action="store_true",
        help="Output the verification result as JSON",
    )


def create_subparser_main():
    """
    Create a main function that uses subparsers instead of the monolithic approach.

    This is a replacement for the main() function in crypt_cli.py for 1.0.0 compatibility.

    Returns:
        Tuple of (parser, parsed args), or 1 when no command was given.
    """
    parser = build_subparser()

    # Parse arguments
    args = parser.parse_args()

    # Handle the case where no command is provided
    if args.action is None:
        parser.print_help()
        return 1

    return parser, args


def build_subparser():
    """
    Build the subparser-based argument parser WITHOUT parsing anything.

    Split out of create_subparser_main so the parser can be introspected:
    a factory that reads sys.argv cannot be asked what surface it exposes,
    and the GUI-argv lint (gitlab#186) has to compare against the same
    parser the CLI actually uses, not a reconstruction of it.

    Returns:
        The configured argparse.ArgumentParser.
    """
    # Set up main argument parser with subcommands
    parser = argparse.ArgumentParser(
        description="Encrypt or decrypt files with password protection\n\nEnvironment Variables:\n  CRYPT_PASSWORD    Password for encryption/decryption (alternative to -p)",
        formatter_class=argparse.RawTextHelpFormatter,
    )

    # Global options
    parser.add_argument("--progress", action="store_true", help="Show progress bar")
    parser.add_argument(
        "--parallel-kdf",
        action="store_true",
        help="Derive the independent KDF components concurrently on a thread pool. "
        "Applies to every producible format (the derived key is byte-identical, so "
        "the flag is never needed to decrypt). Speeds up configs with several "
        "memory-hard KDFs (Argon2, Scrypt); pure hash-round components gain "
        "little (they serialize on the Python GIL).",
    )
    parser.add_argument(
        "--kdf-workers",
        type=int,
        default=None,
        metavar="N",
        help="Number of parallel workers for KDF (default: auto-detect; capped at CPU "
        "count, component count and a concurrent-memory safety ceiling). "
        "Only used with --parallel-kdf.",
    )
    parser.add_argument("--verbose", action="store_true", help="Show hash/kdf details")
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Show detailed debug information. Secret values (passwords, key material, "
        "KDF intermediates, hardware peppers) are redacted to length + SHA-256 "
        "fingerprint by default; combine with --unsafe-show-secrets to log them "
        "in cleartext (test files only!)",
    )
    parser.add_argument(
        "--unsafe-show-secrets",
        action="store_true",
        help="UNSAFE: show secret values in cleartext in --debug output instead of "
        "redacting them. Only valid together with --debug.",
    )
    parser.add_argument(
        "--quiet",
        "-q",
        action="store_true",
        help="Suppress all output except decrypted content and exit code",
    )
    parser.add_argument(
        "--yes",
        "-y",
        action="store_true",
        help="Automatic yes to prompts (for install-dependencies command)",
    )
    parser.add_argument(
        "--identity-store",
        dest="identity_store",
        metavar="PATH",
        help="Path to identity store directory (default: ~/.openssl_encrypt/identities/). "
        "Can also be set via OPENSSL_ENCRYPT_IDENTITY_STORE environment variable.",
    )
    parser.add_argument(
        "--keyring-remove",
        metavar="LABEL",
        help="Remove a stored password from the OS keyring and exit",
    )

    # Create subparsers for each command
    subparsers = parser.add_subparsers(
        dest="action",
        help="Available commands",
        metavar="command",
    )

    # Set up subparsers for each command
    encrypt_parser = subparsers.add_parser(
        "encrypt",
        help="Encrypt files with password protection",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_encrypt_parser(encrypt_parser)
    _add_json_flag(encrypt_parser)

    decrypt_parser = subparsers.add_parser(
        "decrypt",
        help="Decrypt previously encrypted files",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_decrypt_parser(decrypt_parser)
    _add_json_flag(decrypt_parser)

    rekey_parser = subparsers.add_parser(
        "rekey",
        help="Re-encrypt a file with a new password",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_rekey_parser(rekey_parser)
    _add_json_flag(rekey_parser)

    armor_parser = subparsers.add_parser(
        "armor",
        help="ASCII-armor an existing encrypted file (paste-safe Base64 envelope)",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_armor_parser(armor_parser)
    _add_json_flag(armor_parser)

    dearmor_parser = subparsers.add_parser(
        "dearmor",
        help="Recover the raw binary form of an ASCII-armored file",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_armor_parser(dearmor_parser)
    _add_json_flag(dearmor_parser)

    shred_parser = subparsers.add_parser(
        "shred",
        help="Securely delete files",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_shred_parser(shred_parser)
    _add_json_flag(shred_parser)

    generate_password_parser = subparsers.add_parser(
        "generate-password",
        help="Generate cryptographically secure passwords",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_generate_password_parser(generate_password_parser)

    derive_password_parser = subparsers.add_parser(
        "derive-password",
        help="Derive a key from a password using configured hash/KDF algorithms",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_derive_password_parser(derive_password_parser)
    _add_json_flag(derive_password_parser)

    security_info_parser = subparsers.add_parser(
        "security-info",
        help="Display security information and algorithms",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_simple_parser(security_info_parser)
    _add_json_flag(security_info_parser)

    analyze_security_parser = subparsers.add_parser(
        "analyze-security",
        help="Analyze current security configuration and display security score",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_analyze_security_parser(analyze_security_parser)
    # analyze-config reuses setup_analyze_security_parser and adds its own
    # --output-format, so this flag is registered on the analyze-security
    # command directly (not in the shared setup) to avoid a duplicate option
    # (gitlab#162).
    analyze_security_parser.add_argument(
        "--output-format",
        choices=["text", "json"],
        default="text",
        help="Output format for the security analysis (default: text). "
        "json emits the analysis document on stdout for scripting/GUI use.",
    )

    config_wizard_parser = subparsers.add_parser(
        "config-wizard",
        help="Interactive configuration wizard for security settings",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_simple_parser(config_wizard_parser)

    analyze_config_parser = subparsers.add_parser(
        "analyze-config",
        help="Analyze configuration for security, performance, and compatibility",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_analyze_config_parser(analyze_config_parser)
    # --json is the total-json alias for the pre-existing --output-format json
    # (gitlab#268); the emitted document keeps its frozen shape.
    _add_json_flag(analyze_config_parser)

    template_parser = subparsers.add_parser(
        "template",
        help="Template management operations",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_template_parser(template_parser)

    smart_recommendations_parser = subparsers.add_parser(
        "smart-recommendations",
        help="AI-powered security recommendations",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_smart_recommendations_parser(smart_recommendations_parser)

    test_parser = subparsers.add_parser(
        "test",
        help="Run security test suites (fuzz, side-channel, KAT, benchmark, memory)",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_test_parser(test_parser)

    identity_parser = subparsers.add_parser(
        "identity",
        help="Manage post-quantum identities for asymmetric encryption",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_identity_parser(identity_parser)

    check_argon2_parser = subparsers.add_parser(
        "check-argon2",
        help="Verify Argon2 implementation",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_simple_parser(check_argon2_parser)
    _add_json_flag(check_argon2_parser)

    check_pqc_parser = subparsers.add_parser(
        "check-pqc",
        help="Check post-quantum cryptography support",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_simple_parser(check_pqc_parser)
    _add_json_flag(check_pqc_parser)

    check_password_parser = subparsers.add_parser(
        "check-password",
        help="Report the strength of a password (read-only; no encryption)",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_check_password_parser(check_password_parser)

    version_parser = subparsers.add_parser(
        "version",
        help="Show version information",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_simple_parser(version_parser)
    _add_json_flag(version_parser)

    show_version_file_parser = subparsers.add_parser(
        "show-version-file",
        help="Show detailed version file information",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_simple_parser(show_version_file_parser)
    _add_json_flag(show_version_file_parser)

    # Registry-based algorithm listing command
    if REGISTRY_AVAILABLE:
        list_algorithms_parser = subparsers.add_parser(
            "list-algorithms",
            help="List available cryptographic algorithms (ciphers, hashes, KDFs, KEMs, signatures)",
            formatter_class=argparse.RawTextHelpFormatter,
        )
        setup_list_algorithms_parser(list_algorithms_parser)
        _add_json_flag(list_algorithms_parser)

    # Algorithm availability information (JSON output for GUI)
    if REGISTRY_AVAILABLE:
        subparsers.add_parser(
            "list-available-algorithms",
            help="List all algorithms with availability status and library requirements (JSON output)",
            formatter_class=argparse.RawTextHelpFormatter,
        )

    # Install optional dependencies (liboqs, liboqs-python, threefish)
    subparsers.add_parser(
        "install-dependencies",
        help="Install optional crypto libraries (liboqs, liboqs-python, threefish) after base package install",
        formatter_class=argparse.RawTextHelpFormatter,
    )

    # Telemetry management command
    telemetry_parser = subparsers.add_parser(
        "telemetry",
        help="Manage telemetry settings and view pending events",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_telemetry_parser(telemetry_parser)

    # Keyserver management command
    keyserver_parser = subparsers.add_parser(
        "keyserver",
        help="Manage keyserver settings and fetch/upload public keys",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_keyserver_parser(keyserver_parser)

    # HSM (Hardware Security Module) management command
    hsm_parser = subparsers.add_parser(
        "hsm",
        help="Manage HSM (Hardware Security Module) plugins and FIDO2 credentials",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_hsm_parser(hsm_parser)

    # Recovery-slot management (envelope DEK recovery credentials)
    list_recovery_parser = subparsers.add_parser(
        "list-recovery",
        help="List the recovery slots on an envelope file",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_list_recovery_parser(list_recovery_parser)

    recover_parser = subparsers.add_parser(
        "recover",
        help="Decrypt a file using a recovery credential (code/passphrase)",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_recover_parser(recover_parser)

    add_recovery_parser = subparsers.add_parser(
        "add-recovery",
        help="Add a recovery slot (code/passphrase) to an envelope file",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_add_recovery_parser(add_recovery_parser)

    remove_recovery_parser = subparsers.add_parser(
        "remove-recovery",
        help="Remove a recovery slot (by id) from an envelope file",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_remove_recovery_parser(remove_recovery_parser)

    # Plugin management (signing / trust-key enrollment) — #66
    plugin_parser = subparsers.add_parser(
        "plugin",
        help="Manage plugin signatures and trusted signing keys",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_plugin_parser(plugin_parser)

    verify_integrity_parser = subparsers.add_parser(
        "verify-integrity",
        help="Verify the signed source-integrity manifest (see docs/SOURCE_INTEGRITY.md)",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    verify_integrity_parser.add_argument(
        "--manifest", metavar="PATH", help="Path to manifest.json (default: bundled)"
    )
    verify_integrity_parser.add_argument(
        "--signature", metavar="PATH", help="Path to manifest.json.asc (default: bundled)"
    )
    verify_integrity_parser.add_argument(
        "--pubkey", metavar="PATH", help="Path to the signing public key (default: bundled)"
    )
    verify_integrity_parser.add_argument(
        "--json", action="store_true", help="Emit a JSON report (trust warning retained)"
    )
    verify_integrity_parser.add_argument(
        "--quiet",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Shorten the trust warning to one line",
    )
    vi_scope = verify_integrity_parser.add_mutually_exclusive_group()
    vi_scope.add_argument(
        "--installed",
        dest="vi_installed",
        action="store_true",
        default=None,
        help="Force installed-package scope (Python source only); default: auto-detect",
    )
    vi_scope.add_argument(
        "--source",
        dest="vi_installed",
        action="store_false",
        help="Force source-checkout scope (full manifest); default: auto-detect",
    )

    # Sign command — detached post-quantum file signature (feature #1)
    sign_parser = subparsers.add_parser(
        "sign",
        help="Create a detached post-quantum signature for a file",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_sign_parser(sign_parser)
    _add_json_flag(sign_parser)

    # Verify-signature command — verify a detached signature
    verify_signature_parser = subparsers.add_parser(
        "verify-signature",
        help="Verify a detached signature for a file",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    setup_verify_signature_parser(verify_signature_parser)

    # Note: Steganography is now integrated into encrypt/decrypt commands
    # rather than separate commands

    return parser
