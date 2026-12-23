#!/usr/bin/env python3
"""
Post-Quantum Cryptography Module

This module provides support for post-quantum cryptographic algorithms
using the liboqs-python wrapper for liboqs.
"""

import base64
import ctypes
import hashlib
import json
import logging
import os
import secrets
import sys
import time
from enum import Enum
from typing import Optional, Tuple, Union

from .algorithm_warnings import (
    get_recommended_replacement,
    is_deprecated,
    warn_deprecated_algorithm,
)
from .crypt_utils import eprint, sanitize_for_display
from .debug_redaction import debug_secret
from .secure_memory import SecureBytes, secure_memzero, secure_string

# Set up module-level logger
logger = logging.getLogger(__name__)

#: gitlab#363: the ONE definition of the symmetric data ciphers the PQC hybrid
#: path dispatches (``PQCipher.encrypt``/``decrypt`` and the liboqs adapter).
#: ``pqc_adapter.SUPPORTED_DATA_CIPHERS``, the refusal texts and both
#: ``--encryption-data`` parsers derive from it.
#: Adding a name here without a dispatch branch does not enable it: the
#: dispatch still fails closed (gitlab#295 / gitlab#356).
PQC_DATA_CIPHERS: Tuple[str, ...] = (
    "aes-gcm",
    "chacha20-poly1305",
    "xchacha20-poly1305",
    "aes-gcm-siv",
    "aes-siv",
    "aes-ocb3",
)

#: The ``--encryption-data`` choices of the main parser, sorted by name (the
#: order that parser has always listed them in).
PQC_CLI_DATA_CIPHERS: Tuple[str, ...] = tuple(sorted(PQC_DATA_CIPHERS))

#: The ``encrypt`` subparser never offered the deprecated aes-ocb3 and still
#: does not.
PQC_SUBPARSER_DATA_CIPHERS: Tuple[str, ...] = tuple(
    cipher for cipher in PQC_CLI_DATA_CIPHERS if cipher != "aes-ocb3"
)

#: gitlab#385: text of the refusal when the XChaCha20-Poly1305 implementation
#: cannot be loaded (it used to be replaced by ChaCha20-Poly1305 silently).
_XCHACHA_UNAVAILABLE = (
    "The xchacha20-poly1305 data cipher is not available in this installation; "
    "refusing to substitute ChaCha20-Poly1305 for it"
)

#: Labels a 1.4.x PQC writer could record while the bytes were AES-GCM
#: (WRITER_SPEC_RESOLUTION.md W-24).
W24_MISLABELLED_14X_LABELS = frozenset(
    {"threefish-512", "threefish-1024", "fernet", "camellia", "aes-ocb3"}
)

#: The W-24 labels that are NOT a real cipher on this line: they are explicit
#: aliases of AES-GCM here (gitlab#380), in the adapter and in the native
#: ``PQCipher`` dispatch alike. (aes-ocb3 is a real cipher on 1.4.x.)
W24_AES_GCM_ALIAS_LABELS = W24_MISLABELLED_14X_LABELS - frozenset(PQC_DATA_CIPHERS)


def unknown_label_warning(label) -> None:
    """Say that a PQC data-cipher label is read as AES-GCM (1.4 line, decryption only).

    Args:
        label: The label from the file header (untrusted: escaped and cut).
    """
    message = (
        "WARNING: this file records the PQC data cipher "
        f"'{sanitize_for_display(str(label)):.40}', which this release does not "
        "know; reading it as AES-GCM, as releases up to 1.4.9 did. Re-encrypt the "
        "file (release 1.5 refuses such a label)."
    )
    logger.warning(message)
    eprint(message)


def public_key_part(private_key: bytes) -> bytes:
    """
    Extract a deterministic public-key-like value from a private key.

    .. deprecated::
        This function is only retained for backward-compatible decryption of
        files encrypted with the legacy simulation mode. It MUST NOT be used
        for new encryptions (CRIT-3).

    Args:
        private_key: The private key bytes

    Returns:
        bytes: A deterministic identifier derived from the private key
    """
    # Use secure memory for operations with private key data
    with SecureBytes(private_key) as secure_private_key:
        if len(secure_private_key) <= 16:
            return bytes(secure_private_key)
        else:
            return bytes(secure_private_key[:16])


# Environment variable to control PQC initialization messages

# Try to import PQC libraries, provide fallbacks if not available
LIBOQS_AVAILABLE = False
oqs = None

# Check for quiet mode environment variable
PQC_QUIET = os.environ.get("PQC_QUIET", "").lower() in ("1", "true", "yes", "on")


def _env_allow_legacy_testdata() -> bool:
    """Whether reading the insecure legacy TESTDATA formats is opted in via env.

    Resolved at decrypt time so the environment can enable legacy migration
    without any code change; defaults to disabled (secure). See issue #54.
    """
    return os.environ.get("OPENSSL_ENCRYPT_ALLOW_LEGACY_TESTDATA", "").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


try:
    import oqs

    # Check essential methods that we need to verify compatibility
    kem_methods_available = hasattr(oqs, "get_enabled_kem_mechanisms") or hasattr(
        oqs, "get_supported_kem_mechanisms"
    )

    if kem_methods_available:
        LIBOQS_AVAILABLE = True
        # Testing KeyEncapsulation creation
        try:
            test_mechanisms = oqs.get_enabled_kem_mechanisms()
            if test_mechanisms:
                test_kem = oqs.KeyEncapsulation(test_mechanisms[0])
                # Clean up test object
                test_kem = None
        except Exception:
            pass
    else:
        LIBOQS_AVAILABLE = False
except ImportError:
    LIBOQS_AVAILABLE = False
except Exception:
    LIBOQS_AVAILABLE = False


class PQCAuthenticationError(ValueError):
    """AEAD authentication failure during PQC decryption.

    Subclasses ValueError for backward compatibility with existing callers.
    Used structurally (no error-string matching) to scope the legacy
    KEM-key-derivation compatibility retry to authentication failures only.
    """


# Define supported PQC algorithms
class PQCAlgorithm(Enum):
    # NIST FIPS 203 standardized naming (ML-KEM)
    ML_KEM_512 = "ML-KEM-512"
    ML_KEM_768 = "ML-KEM-768"
    ML_KEM_1024 = "ML-KEM-1024"

    # Legacy Kyber naming scheme (deprecated, will be removed in future)
    # For backward compatibility only
    KYBER512 = "Kyber512"  # Deprecated: use ML_KEM_512 instead
    KYBER768 = "Kyber768"  # Deprecated: use ML_KEM_768 instead
    KYBER1024 = "Kyber1024"  # Deprecated: use ML_KEM_1024 instead

    # Legacy format with hyphens (deprecated, will be removed in future)
    KYBER512_LEGACY = "Kyber-512"  # Deprecated: use ML_KEM_512 instead
    KYBER768_LEGACY = "Kyber-768"  # Deprecated: use ML_KEM_768 instead
    KYBER1024_LEGACY = "Kyber-1024"  # Deprecated: use ML_KEM_1024 instead

    # Signature algorithms (NIST FIPS 204/205/206 standardized naming)
    ML_DSA_44 = "ML-DSA-44"  # NIST FIPS 204 (formerly Dilithium2)
    ML_DSA_65 = "ML-DSA-65"  # NIST FIPS 204 (formerly Dilithium3)
    ML_DSA_87 = "ML-DSA-87"  # NIST FIPS 204 (formerly Dilithium5)
    FN_DSA_512 = "FN-DSA-512"  # NIST FIPS 206 (formerly Falcon-512)
    FN_DSA_1024 = "FN-DSA-1024"  # NIST FIPS 206 (formerly Falcon-1024)
    SLH_DSA_SHA2_128F = "SLH-DSA-SHA2-128F"  # NIST FIPS 205 (formerly SPHINCS+-SHA2-128f)
    SLH_DSA_SHA2_256F = "SLH-DSA-SHA2-256F"  # NIST FIPS 205 (formerly SPHINCS+-SHA2-256f)

    # NIST Round 2 Additional Signature Algorithms
    # MAYO (Oil-and-Vinegar multivariate signature scheme)
    MAYO_1 = "MAYO-1"  # Level 1 (128-bit security)
    MAYO_3 = "MAYO-3"  # Level 3 (192-bit security)
    MAYO_5 = "MAYO-5"  # Level 5 (256-bit security)

    # CROSS (Codes and Restricted Objects Signature Scheme)
    CROSS_128 = "CROSS-128"  # Level 1 (128-bit security)
    CROSS_192 = "CROSS-192"  # Level 3 (192-bit security)
    CROSS_256 = "CROSS-256"  # Level 5 (256-bit security)

    # Legacy signature algorithm names (deprecated, will be removed in future)
    DILITHIUM2 = "Dilithium2"  # Deprecated: use ML_DSA_44 instead
    DILITHIUM3 = "Dilithium3"  # Deprecated: use ML_DSA_65 instead
    DILITHIUM5 = "Dilithium5"  # Deprecated: use ML_DSA_87 instead
    FALCON512 = "Falcon-512"  # Deprecated: use FN_DSA_512 instead
    FALCON1024 = "Falcon-1024"  # Deprecated: use FN_DSA_1024 instead
    SPHINCSSHA2128F = "SPHINCS+-SHA2-128f"  # Deprecated: use SLH_DSA_SHA2_128F instead
    SPHINCSSHA2256F = "SPHINCS+-SHA2-256f"  # Deprecated: use SLH_DSA_SHA2_256F instead


# Create mappings for algorithm name translation
LEGACY_TO_STANDARD_ALGORITHM_MAP = {
    # Kyber/ML-KEM mappings
    "Kyber512": "ML-KEM-512",
    "Kyber768": "ML-KEM-768",
    "Kyber1024": "ML-KEM-1024",
    "Kyber-512": "ML-KEM-512",
    "Kyber-768": "ML-KEM-768",
    "Kyber-1024": "ML-KEM-1024",
    "kyber512-hybrid": "ml-kem-512-hybrid",
    "kyber768-hybrid": "ml-kem-768-hybrid",
    "kyber1024-hybrid": "ml-kem-1024-hybrid",
    # Signature algorithm mappings
    "Dilithium2": "ML-DSA-44",
    "Dilithium3": "ML-DSA-65",
    "Dilithium5": "ML-DSA-87",
    "Falcon-512": "FN-DSA-512",
    "Falcon-1024": "FN-DSA-1024",
    "SPHINCS+-SHA2-128f": "SLH-DSA-SHA2-128F",
    "SPHINCS+-SHA2-256f": "SLH-DSA-SHA2-256F",
}

# Reverse mapping for backward compatibility
STANDARD_TO_LEGACY_ALGORITHM_MAP = {v: k for k, v in LEGACY_TO_STANDARD_ALGORITHM_MAP.items()}


def normalize_algorithm_name(name: str, use_standard: bool = True) -> str:
    """
    Normalize algorithm names between legacy and standard NIST naming.

    Args:
        name (str): The algorithm name to normalize
        use_standard (bool): If True, convert legacy names to standard; if False,
                            convert standard names to legacy

    Returns:
        str: The normalized algorithm name
    """
    if use_standard:
        # Convert legacy name to standard name
        return LEGACY_TO_STANDARD_ALGORITHM_MAP.get(name, name)
    else:
        # Convert standard name to legacy name
        return STANDARD_TO_LEGACY_ALGORITHM_MAP.get(name, name)


def check_pqc_support(quiet: bool = False) -> Tuple[bool, Optional[str], list]:
    """
    Check if post-quantum cryptography is available and which algorithms are supported.

    Args:
        quiet (bool): Whether to suppress output messages

    Returns:
        tuple: (is_available, version, supported_algorithms)
    """
    # Respect both the parameter and the global environment variable setting
    should_be_quiet = quiet or PQC_QUIET

    if not LIBOQS_AVAILABLE:
        return False, None, []

    try:
        # Get liboqs version
        version = "unknown"
        if hasattr(oqs, "get_version"):
            version = oqs.get_version()
        elif hasattr(oqs, "OQS_VERSION"):
            version = oqs.OQS_VERSION
        elif hasattr(oqs, "oqs_version"):
            version = oqs.oqs_version

        # Get supported algorithms
        supported_algorithms = []

        # Check KEM algorithms
        try:
            if hasattr(oqs, "get_enabled_kem_mechanisms"):
                legacy_algorithms = oqs.get_enabled_kem_mechanisms()
                # Convert legacy names to standardized names
                for alg in legacy_algorithms:
                    # Add both legacy and standardized names for compatibility
                    supported_algorithms.append(alg)
                    # If we have a mapping to a standard name, add it too
                    std_name = normalize_algorithm_name(alg, use_standard=True)
                    if std_name != alg:
                        supported_algorithms.append(std_name)
            elif hasattr(oqs, "get_supported_kem_mechanisms"):
                legacy_algorithms = oqs.get_supported_kem_mechanisms()
                # Convert legacy names to standardized names
                for alg in legacy_algorithms:
                    supported_algorithms.append(alg)
                    std_name = normalize_algorithm_name(alg, use_standard=True)
                    if std_name != alg:
                        supported_algorithms.append(std_name)
            else:
                # No mechanism-listing API (#109): report nothing rather than
                # fabricate a KEM list that masks a non-functional backend.
                if not should_be_quiet:
                    logger.warning(
                        "liboqs exposes no KEM mechanism-listing API; "
                        "reporting no KEM algorithms"
                    )
        except Exception as e:
            # Enumeration failed (#109): report nothing rather than fabricate.
            if not should_be_quiet:
                logger.warning(f"Could not enumerate liboqs KEM mechanisms: {e}")

        # Check signature algorithms (less important for us)
        try:
            if hasattr(oqs, "get_enabled_sig_mechanisms"):
                legacy_sig_algorithms = oqs.get_enabled_sig_mechanisms()
                # Convert legacy names to standardized names
                for alg in legacy_sig_algorithms:
                    # Add both legacy and standardized names for compatibility
                    supported_algorithms.append(alg)
                    # If we have a mapping to a standard name, add it too
                    std_name = normalize_algorithm_name(alg, use_standard=True)
                    if std_name != alg:
                        supported_algorithms.append(std_name)
            elif hasattr(oqs, "get_supported_sig_mechanisms"):
                legacy_sig_algorithms = oqs.get_supported_sig_mechanisms()
                # Convert legacy names to standardized names
                for alg in legacy_sig_algorithms:
                    supported_algorithms.append(alg)
                    std_name = normalize_algorithm_name(alg, use_standard=True)
                    if std_name != alg:
                        supported_algorithms.append(std_name)
            else:
                # No mechanism-listing API (#109): report nothing rather than
                # fabricate a signature-algorithm list.
                if not should_be_quiet:
                    logger.warning(
                        "liboqs exposes no signature mechanism-listing API; "
                        "reporting no signature algorithms"
                    )
        except Exception as e:
            # Enumeration failed (#109): report nothing rather than fabricate.
            if not should_be_quiet:
                logger.warning(f"Could not enumerate liboqs signature mechanisms: {e}")

        return True, version, supported_algorithms
    except Exception:
        # Backend is broken (#109): report the truth — unavailable, no
        # algorithms. The old code returned a fabricated ML-KEM/Kyber list
        # here, masking a non-functional backend from every caller that
        # tested membership before constructing PQC objects.
        return False, None, []


class PQCipher:
    """
    Post-Quantum Cipher implementation using liboqs

    This implementation combines post-quantum key encapsulation with
    configurable symmetric encryption algorithms.
    """

    def __init__(
        self,
        algorithm: Union[PQCAlgorithm, str],
        quiet: bool = False,
        encryption_data: str = "aes-gcm",
        verbose: bool = False,
        debug: bool = False,
        allow_legacy_testdata: bool = False,
        format_version: Optional[int] = None,
    ):
        """
        Initialize a post-quantum cipher instance

        Args:
            algorithm (Union[PQCAlgorithm, str]): The post-quantum algorithm to use
            quiet (bool): Whether to suppress output messages
            encryption_data (str): Symmetric encryption algorithm to use ('aes-gcm', 'chacha20-poly1305', etc.)
            verbose (bool): Whether to show detailed information
            debug (bool): Whether to show debug level information
            format_version (int, optional): File format version. >= 12 uses HKDF
                for KEM key derivation; older versions use legacy SHA-256.

        Raises:
            ValueError: If liboqs is not available or algorithm not supported
            ImportError: If required dependencies are missing
        """
        self.format_version = format_version
        # Respect both parameter and environment variable
        should_be_quiet = quiet or PQC_QUIET

        # Configure algorithm warnings system based on verbose or debug flag
        from .algorithm_warnings import AlgorithmWarningConfig

        AlgorithmWarningConfig.configure(verbose_mode=verbose or debug)

        if not LIBOQS_AVAILABLE:
            raise ImportError(
                "liboqs-python is required for post-quantum cryptography. "
                "Install with: pip install liboqs-python"
            )

        # Check if algorithm is deprecated and issue warning
        if isinstance(algorithm, str) and is_deprecated(algorithm):
            replacement = get_recommended_replacement(algorithm)
            warn_deprecated_algorithm(algorithm, "PQCipher initialization")
            # Only show direct warning messages if verbose or not an INFO warning about Kyber vs ML-KEM
            kyber_or_mlkem_warning = "kyber" in algorithm.lower() or "ml-kem" in algorithm.lower()
            if not should_be_quiet and replacement and (verbose or not kyber_or_mlkem_warning):
                eprint(f"Warning: The algorithm '{algorithm}' is deprecated.")
                eprint(f"Consider using '{replacement}' instead for better security.")

            # Try to normalize to standardized name if available
            standardized_name = normalize_algorithm_name(algorithm, use_standard=True)
            if standardized_name != algorithm:
                if not should_be_quiet and verbose:
                    eprint(
                        f"Using standardized algorithm name '{standardized_name}' instead of '{algorithm}'"
                    )
                algorithm = standardized_name

        # Check if encryption_data is deprecated
        if is_deprecated(encryption_data):
            data_replacement = get_recommended_replacement(encryption_data)
            warn_deprecated_algorithm(encryption_data, "PQC data encryption")
            # Only show direct warning messages if verbose or not an INFO level warning
            if not should_be_quiet and data_replacement and verbose:
                eprint(f"Warning: The data encryption algorithm '{encryption_data}' is deprecated.")
                eprint(f"Consider using '{data_replacement}' instead for better security.")

        # Store the encryption_data parameter
        self.encryption_data = encryption_data

        # Import required symmetric encryption algorithms
        try:
            from cryptography.hazmat.primitives.ciphers.aead import (
                AESGCM,
                AESGCMSIV,
                AESOCB3,
                AESSIV,
                ChaCha20Poly1305,
            )

            self.AESGCM = AESGCM
            self.ChaCha20Poly1305 = ChaCha20Poly1305
            self.AESSIV = AESSIV
            self.AESGCMSIV = AESGCMSIV
            self.AESOCB3 = AESOCB3
        except ImportError:
            raise ImportError("The 'cryptography' library is required")

        # Check available algorithms
        supported = check_pqc_support(quiet=should_be_quiet)[2]

        # Store quiet mode and debug mode for use in other methods
        self.quiet = should_be_quiet
        self.debug = debug

        # SECURITY: the legacy TESTDATA / PQC_TEST_DATA "simulation" formats
        # bypass real encryption and are only readable when explicitly opted in
        # (this argument or OPENSSL_ENCRYPT_ALLOW_LEGACY_TESTDATA env var). Normal
        # decryption must never take that passthrough path, otherwise a crafted
        # file forges arbitrary plaintext with no key (issue #54). The env var is
        # resolved at decrypt time via _env_allow_legacy_testdata().
        self.allow_legacy_testdata = bool(allow_legacy_testdata)

        # Map the requested algorithm to an available one
        if isinstance(algorithm, str):
            # Convert string to actual algorithm name
            requested_algo = algorithm

            # Try to normalize to standard name first
            standard_name = normalize_algorithm_name(requested_algo, use_standard=True)

            # If we have a standardized name different from the original, use it preferentially
            if standard_name != requested_algo and standard_name in supported:
                self.algorithm_name = standard_name
                # Log a deprecation warning if we're using a legacy name
                if not should_be_quiet:
                    eprint(
                        f"Warning: Algorithm name '{requested_algo}' is deprecated. "
                        f"Using standardized name '{standard_name}' instead."
                    )
            # Otherwise, check if the original name is supported
            elif requested_algo in supported:
                self.algorithm_name = requested_algo
            else:
                # As a fallback, look for variants (with/without hyphens, case insensitive)
                requested_base = requested_algo.lower().replace("-", "").replace("_", "")

                # For each supported algorithm, see if it's a variant of the requested one
                matched = False
                for supported_algo in supported:
                    supported_base = supported_algo.lower().replace("-", "").replace("_", "")

                    # Check if the algorithm names match after normalization
                    if supported_base == requested_base:
                        self.algorithm_name = supported_algo
                        matched = True
                        break

                    # Also match on name and number (e.g., Kyber512 matches ML-KEM-512)
                    if ("kyber" in requested_base or "mlkem" in requested_base) and (
                        "kyber" in supported_base or "mlkem" in supported_base
                    ):
                        # Extract the security level (number)
                        req_level = "".join(c for c in requested_base if c.isdigit())
                        sup_level = "".join(c for c in supported_base if c.isdigit())

                        if req_level and sup_level and req_level == sup_level:
                            self.algorithm_name = supported_algo
                            matched = True
                            break

                if not matched:
                    # SECURITY (H3): never silently downgrade to a different
                    # (potentially weaker) algorithm. A request we cannot resolve
                    # exactly must fail loudly so the caller can correct it, rather
                    # than be served an arbitrary "first available" KEM.
                    kem_supported = sorted(
                        {
                            alg
                            for alg in supported
                            if any(x in alg.lower() for x in ["kyber", "ml-kem", "hqc"])
                        }
                    )
                    raise ValueError(
                        f"Unsupported or unavailable post-quantum algorithm: "
                        f"'{requested_algo}'. Refusing to silently downgrade to a "
                        f"different algorithm. Available KEM algorithms: "
                        f"{', '.join(kem_supported) or '(none)'}"
                    )

        elif isinstance(algorithm, PQCAlgorithm):
            # Enum value
            if algorithm.value in supported:
                self.algorithm_name = algorithm.value
            else:
                # Legacy enum values (e.g. Kyber768) must still resolve to their
                # standardized equivalent (ML-KEM-768) at the SAME security level.
                standard_name = normalize_algorithm_name(algorithm.value, use_standard=True)
                if standard_name in supported:
                    self.algorithm_name = standard_name
                else:
                    # Look for variants (normalized, case/hyphen-insensitive)
                    for supported_algo in supported:
                        if algorithm.value.lower().replace(
                            "-", ""
                        ) == supported_algo.lower().replace("-", ""):
                            self.algorithm_name = supported_algo
                            break
                    else:
                        # SECURITY (H3): do not "hope for the best" with an
                        # unsupported enum value — fail loudly rather than risk a
                        # silent downgrade or an opaque downstream failure.
                        raise ValueError(
                            f"Unsupported or unavailable post-quantum algorithm: "
                            f"'{algorithm.value}'. Refusing to silently downgrade. "
                            f"Available algorithms: {', '.join(sorted(set(supported))) or '(none)'}"
                        )

        # Report the actual algorithm being used
        if not self.quiet and verbose:
            eprint(f"Using algorithm: {self.algorithm_name}")

        # All Kyber/ML-KEM/HQC algorithms are KEM algorithms
        self.is_kem = any(x in self.algorithm_name.lower() for x in ["kyber", "ml-kem", "hqc"])

    def _aes_gcm_for_w24_alias_or_refuse(self, symmetric_key, operation: str):
        """Return AES-GCM for a W-24 alias label; refuse every other unknown label.

        The native dispatch used to substitute AES-GCM for ANY label it did not
        know (gitlab#363, the 1.4.x half of gitlab#295): bytes that disagree
        with the cipher the metadata records. The W-24 labels are the one
        documented exception on this line (gitlab#380).

        Args:
            symmetric_key: The derived symmetric key.
            operation: "encryption" or "decryption", for the message.

        Returns:
            An AES-GCM cipher object for a W-24 alias label.

        Raises:
            ValueError: If the label is not a W-24 alias.
        """
        if isinstance(self.encryption_data, str) and (
            self.encryption_data in W24_AES_GCM_ALIAS_LABELS
        ):
            return self.AESGCM(symmetric_key)
        if operation == "decryption" and isinstance(self.encryption_data, str):
            # 1.4 line (maintainer rule 2026-12-20: nothing 1.4.9 decrypts may
            # stop decrypting here). Releases up to 1.4.9 READ any label they
            # did not know as AES-GCM, and wrote AES-GCM bytes under it, so a
            # file whose header carries such a label (written through the API)
            # decrypted there. AES-GCM authenticates: bytes that are not
            # AES-GCM under this key still fail. Encryption stays refused.
            unknown_label_warning(self.encryption_data)
            return self.AESGCM(symmetric_key)
        shown = sanitize_for_display(str(self.encryption_data))[:40]
        raise ValueError(
            f"Unsupported encryption_data cipher '{shown}' for PQC hybrid {operation}; "
            f"supported: {', '.join(PQC_DATA_CIPHERS)}"
        )

    def _derive_symmetric_key(
        self,
        shared_secret: Union[bytes, bytearray],
        key_length: int = 32,
        kem_ciphertext: bytes = None,
    ) -> bytes:
        """Derive a symmetric key from a KEM shared secret.

        For format_version >= 14: HKDF-SHA256 binding the full transcript —
        the algorithm name, the AEAD choice (encryption_data), and a SHA-256
        digest of the KEM encapsulation ciphertext (finding #83). A missing
        ciphertext raises; there is no silent fallback. The info layout is
        pinned for cross-line (1.4.x/1.5.x) byte-identity — DO NOT CHANGE:
        b"openssl_encrypt.kem.v14|" + algorithm + b"|" + encryption_data
        + b"|ct=" + sha256(kem_ciphertext).

        SECURITY NOTE (detection mechanism): ciphertext/metadata substitution
        is detected *via AEAD authentication*, not by an explicit compare —
        a tampered transcript yields a different HKDF key, which fails the
        data cipher's authentication tag. This argument therefore REQUIRES
        the symmetric layer to be an AEAD (all supported PQC data ciphers
        are: AES-GCM/-GCM-SIV/-SIV/-OCB3 and ChaCha20/XChaCha20-Poly1305).
        Wiring a non-authenticated data cipher into the PQC path would
        silently void the transcript binding.

        For format_version >= 12: uses HKDF-SHA256 with algorithm name as info,
        providing proper domain separation and extract-then-expand semantics.

        For legacy formats (< 12 or None): uses bare SHA-256 for backward
        compatibility with existing encrypted files.

        Args:
            shared_secret: Raw shared secret from KEM encapsulation/decapsulation.
                HKDF and SHA-256 accept the bytearray-backed SecureBytes
                container directly, so callers pass it without a bytes() copy
                (gitlab#379).
            key_length: Desired key length in bytes (default 32 for AES-256).
            kem_ciphertext: The KEM encapsulation ciphertext; required for
                format_version >= 14, ignored below.

        Returns:
            Derived symmetric key bytes.

        Raises:
            ValueError: If format_version >= 14 and kem_ciphertext is missing.
        """
        if self.format_version is not None and self.format_version >= 14:
            if kem_ciphertext is None:
                raise ValueError(
                    "format_version >= 14 requires the KEM ciphertext for "
                    "transcript-bound key derivation (finding #83); refusing "
                    "to derive without it"
                )
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.kdf.hkdf import HKDF

            return HKDF(
                algorithm=hashes.SHA256(),
                length=key_length,
                salt=None,
                info=b"openssl_encrypt.kem.v14|"
                + self.algorithm_name.encode()
                + b"|"
                + self.encryption_data.encode()
                + b"|ct="
                + hashlib.sha256(kem_ciphertext).digest(),
            ).derive(shared_secret)
        elif self.format_version is not None and self.format_version >= 12:
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.kdf.hkdf import HKDF

            return HKDF(
                algorithm=hashes.SHA256(),
                length=key_length,
                salt=None,
                info=b"openssl_encrypt-kem-key-" + self.algorithm_name.encode(),
            ).derive(shared_secret)
        else:
            return hashlib.sha256(shared_secret).digest()

    def generate_keypair(self) -> Tuple[bytes, bytes]:
        """
        Generate a post-quantum keypair

        Returns:
            Tuple[bytes, bytes]: (public_key, private_key)
        """
        if not self.is_kem:
            raise ValueError("This method is only supported for KEM algorithms")

        try:
            with oqs.KeyEncapsulation(self.algorithm_name) as kem:
                try:
                    public_key = kem.generate_keypair()
                    private_key = kem.export_secret_key()
                except AttributeError:
                    # Some versions use different method names
                    if hasattr(kem, "keypair"):
                        public_key = kem.keypair()
                    else:
                        # Try alternate API
                        kem.generate_keypair()
                        public_key = kem.export_public_key()

                    private_key = kem.export_secret_key()

            return public_key, private_key
        except Exception as e:
            if not self.quiet:
                eprint(f"Error generating keypair: {e}")
                # For debugging, show what methods are available
                with oqs.KeyEncapsulation(self.algorithm_name) as kem:
                    eprint(f"Available methods: {dir(kem)}")
            raise

    def encapsulate_only(self, public_key: bytes) -> Tuple[bytearray, bytes]:
        """
        Perform KEM encapsulation only (without data encryption).

        This is used for password wrapping in asymmetric mode where we need
        the shared secret to wrap a password, but don't directly encrypt data.

        Args:
            public_key (bytes): Recipient's public key

        Returns:
            Tuple[bytearray, bytes]: (shared_secret, encapsulated_key). The
            shared secret is a wipeable SecureBytes (bytearray subclass):
            secure_memzero() on it is a real in-place wipe (gitlab#379).

        Note:
            Caller is responsible for secure memory handling of shared_secret:
            call secure_memzero() on it after use.
        """
        if not self.is_kem:
            raise ValueError("This method is only supported for KEM algorithms")

        shared_secret = None

        try:
            with oqs.KeyEncapsulation(self.algorithm_name) as kem:
                # Encapsulate to get shared secret. The binding returns it as
                # immutable bytes - that first object cannot be wiped in place
                # and is an unavoidable residual (gitlab#329); copy it into a
                # SecureBytes at once and drop the bytes reference (gitlab#379).
                encapsulated_key, raw_shared_secret = kem.encap_secret(public_key)
                shared_secret = SecureBytes(raw_shared_secret)
                del raw_shared_secret

                if self.debug:
                    logger.debug(
                        f"KEM encapsulation: encapsulated_key={len(encapsulated_key)} bytes, "
                        f"shared_secret={len(shared_secret)} bytes"
                    )

                # Return (shared_secret, encapsulated_key) - caller must handle secure cleanup
                return shared_secret, encapsulated_key

        except Exception as e:
            if not self.quiet:
                eprint(f"Error in KEM encapsulation: {e}")
            # Clean up on error
            if shared_secret is not None:
                secure_memzero(shared_secret)
            raise ValueError(f"KEM encapsulation failed: {e}")

    def decapsulate_only(self, encapsulated_key: bytes, private_key: bytes) -> bytearray:
        """
        Perform KEM decapsulation only (without data decryption).

        This is used for password unwrapping in asymmetric mode where we need
        to recover the shared secret from the encapsulated key.

        Args:
            encapsulated_key (bytes): Encapsulated key from sender
            private_key (bytes): Recipient's private key

        Returns:
            bytearray: Shared secret as a wipeable SecureBytes (bytearray
            subclass): secure_memzero() on it is a real in-place wipe
            (gitlab#379).

        Note:
            Caller is responsible for secure memory handling: call
            secure_memzero() on the result after use.
        """
        if not self.is_kem:
            raise ValueError("This method is only supported for KEM algorithms")

        shared_secret = None

        try:
            # Create KeyEncapsulation with private key
            with oqs.KeyEncapsulation(self.algorithm_name, private_key) as kem:
                # Decapsulate to recover shared secret (only takes encapsulated_key).
                # As in encapsulate_only(): the binding's bytes result is an
                # unavoidable residual; copy it into SecureBytes at once and drop
                # the bytes reference (gitlab#379).
                raw_shared_secret = kem.decap_secret(encapsulated_key)
                shared_secret = SecureBytes(raw_shared_secret)
                del raw_shared_secret

                if self.debug:
                    logger.debug(f"KEM decapsulation: shared_secret={len(shared_secret)} bytes")

                # Return shared secret - caller must handle secure cleanup
                return shared_secret

        except Exception as e:
            if not self.quiet:
                eprint(f"Error in KEM decapsulation: {e}")
            # Clean up on error
            if shared_secret is not None:
                secure_memzero(shared_secret)
            raise ValueError(f"KEM decapsulation failed: {e}")

    def encrypt(self, data: bytes, public_key: bytes, aad: bytes = None) -> bytes:
        """
        Encrypt data using a hybrid post-quantum + symmetric approach

        Args:
            data (bytes): The data to encrypt
            public_key (bytes): The recipient's public key
            aad (bytes, optional): Additional authenticated data for AEAD binding

        Returns:
            bytes: The encrypted data format: encapsulated_key + nonce + ciphertext
        """
        if not self.is_kem:
            raise ValueError("This method is only supported for KEM algorithms")

        if self.debug:
            logger.debug(f"ENCRYPT:PQC_KEM Algorithm: {self.algorithm_name}")
            logger.debug(f"ENCRYPT:PQC_KEM Public key length: {len(public_key)} bytes")
            logger.debug(f"ENCRYPT:PQC_KEM Input data length: {len(data)} bytes")
            logger.debug(f"ENCRYPT:PQC_KEM Symmetric encryption: {self.encryption_data}")

        # gitlab#385: a label that encryption will refuse is refused before the
        # KEM step instead of after it. Encryption only: decryption keeps
        # reading every label releases up to 1.4.9 read (see
        # _aes_gcm_for_w24_alias_or_refuse).
        if not isinstance(self.encryption_data, str) or (
            self.encryption_data not in PQC_DATA_CIPHERS
            and self.encryption_data not in W24_AES_GCM_ALIAS_LABELS
        ):
            raise ValueError(
                "Unsupported encryption_data cipher "
                f"'{sanitize_for_display(str(self.encryption_data)):.40}' for PQC hybrid "
                f"encryption; supported: {', '.join(PQC_DATA_CIPHERS)}"
            )

        # SECURITY (CRIT-1): Test environment detection has been removed.
        # All encryptions now use real PQC KEM regardless of environment.
        shared_secret = None
        symmetric_key = None

        try:
            # Use PQC KEM to establish a shared secret
            with oqs.KeyEncapsulation(self.algorithm_name) as kem:
                # Encapsulate a shared secret with the public key. The binding
                # returns the shared secret as immutable bytes: that first
                # object cannot be wiped in place and is an unavoidable
                # residual (gitlab#329); copy it into a SecureBytes at once and
                # drop the bytes reference so the `finally` wipe below is a
                # real in-place wipe (gitlab#379).
                encapsulated_key, raw_shared_secret = kem.encap_secret(public_key)
                shared_secret = SecureBytes(raw_shared_secret)
                del raw_shared_secret

                # Derive symmetric key from shared secret. M2 [MEM-1]: hold it in
                # SecureBytes (as the decrypt path already does) so secure_memzero
                # in `finally` wipes the actual AES key rather than a copy — the
                # bytes returned by _derive_symmetric_key are immutable and cannot
                # be wiped in place. HKDF / SHA-256 take the bytearray-backed
                # container directly (gitlab#379).
                symmetric_key = SecureBytes(
                    self._derive_symmetric_key(shared_secret, kem_ciphertext=encapsulated_key)
                )

                # Generate random nonce (12 bytes for most AEAD ciphers)
                nonce = secrets.token_bytes(12)

                # Select cipher based on encryption_data setting
                if self.encryption_data == "aes-gcm":
                    cipher = self.AESGCM(symmetric_key)
                elif self.encryption_data == "chacha20-poly1305":
                    cipher = self.ChaCha20Poly1305(symmetric_key)
                elif self.encryption_data == "xchacha20-poly1305":
                    # gitlab#385: no silent substitution. If the XChaCha
                    # implementation cannot be loaded, writing ChaCha20-Poly1305
                    # bytes under this label is refused.
                    try:
                        from openssl_encrypt.modules.crypt_core import XChaCha20Poly1305
                    except ImportError as import_error:
                        raise ValueError(_XCHACHA_UNAVAILABLE) from import_error
                    cipher = XChaCha20Poly1305(symmetric_key)
                elif self.encryption_data == "aes-gcm-siv":
                    cipher = self.AESGCMSIV(symmetric_key)
                elif self.encryption_data == "aes-siv":
                    cipher = self.AESSIV(symmetric_key)
                elif self.encryption_data == "aes-ocb3":
                    cipher = self.AESOCB3(symmetric_key)
                else:
                    # gitlab#363: fail closed. Only the W-24 labels are AES-GCM
                    # here, and explicitly so (gitlab#380); any other unknown
                    # label used to be encrypted with AES-GCM silently.
                    cipher = self._aes_gcm_for_w24_alias_or_refuse(symmetric_key, "encryption")

                # AES-SIV has a different API: encrypt(data, [associated_data])
                if self.encryption_data == "aes-siv":
                    aad_list = [nonce]
                    if aad:
                        aad_list.append(aad)
                    ciphertext = cipher.encrypt(data, aad_list)
                else:
                    ciphertext = cipher.encrypt(nonce, data, aad)

                # Format: encapsulated_key + nonce + ciphertext
                result = encapsulated_key + nonce + ciphertext

                return result

        except Exception as e:
            if not self.quiet:
                eprint(f"Error in post-quantum encryption: {e}")
            raise ValueError(f"PQC encryption failed: {e}")
        finally:
            # Clean up sensitive data
            if shared_secret is not None:
                secure_memzero(shared_secret)
            if symmetric_key is not None:
                secure_memzero(symmetric_key)

    def decrypt(
        self,
        encrypted_data: bytes,
        private_key: bytes,
        file_contents: bytes = None,
        aad: bytes = None,
    ) -> bytes:
        """
        Decrypt data that was encrypted with the corresponding public key

        For format_version >= 12 the symmetric key is derived via HKDF (see
        _derive_symmetric_key). Files written by openssl_encrypt 1.4.x releases
        <= 1.4.7 carry the same format_version but used the legacy bare-SHA256
        derivation; to keep those decryptable, a failed v12+ decryption is
        retried once with the legacy derivation. A wrong key cannot pass the
        AEAD authentication, so the retry cannot produce silently wrong
        plaintext, and no attacker-controllable downgrade is introduced (the
        legacy-keyed file population legitimately exists).

        Args:
            encrypted_data (bytes): The encrypted data
            private_key (bytes): The recipient's private key
            file_contents (bytes, optional): The full original encrypted file contents
                                           for recovery if direct decryption fails
            aad (bytes, optional): Additional authenticated data (must match encryption AAD)

        Returns:
            bytes: The decrypted data

        Raises:
            ValueError: If decryption fails
        """
        try:
            return self._decrypt_impl(encrypted_data, private_key, file_contents, aad)
        except PQCAuthenticationError:
            if self.format_version is None or not 12 <= self.format_version < 14:
                # The legacy retry exists for files written by 1.4.x releases
                # <= 1.4.7, which are only v12/v13. No v14+ file can carry a
                # legacy bare-SHA256 key, so v14+ never retries.
                raise
            # v12/v13 HKDF-keyed authentication failed: retry once with the
            # legacy bare-SHA256 KEM key used by 1.4.x releases <= 1.4.7.
            # Non-authentication failures (metadata mismatch, structural
            # errors) are re-raised immediately above and never retried.
            try:
                plaintext = self._decrypt_impl(
                    encrypted_data,
                    private_key,
                    file_contents,
                    aad,
                    legacy_kem_kdf=True,
                )
            except Exception as legacy_error:
                raise ValueError(
                    "PQC decryption failed with both the HKDF (v12+) and the "
                    "legacy KEM key derivation. The file may be corrupted or "
                    "the wrong private key was provided."
                    # Chained (gitlab#119): the message is static and says
                    # nothing about which attempt failed or why, so the inner
                    # exception was the only diagnostic and was being
                    # discarded. No oracle: the text a caller sees is
                    # unchanged, and the cause is visible only in a traceback.
                ) from legacy_error
            if not self.quiet:
                eprint(
                    "NOTICE: this file was encrypted with the legacy (pre-1.4.8) "
                    "KEM key derivation. It remains readable, but re-encrypting "
                    "it is recommended for cross-version compatibility."
                )
            return plaintext

    def _decrypt_impl(
        self,
        encrypted_data: bytes,
        private_key: bytes,
        file_contents: bytes = None,
        aad: bytes = None,
        legacy_kem_kdf: bool = False,
    ) -> bytes:
        """Single decryption attempt; see decrypt() for the public contract.

        Args:
            legacy_kem_kdf: When True, derive the KEM symmetric key with the
                legacy bare-SHA256 scheme regardless of format_version (used
                by the compatibility retry in decrypt()).
        """
        if self.debug:
            logger.debug(
                f"DECRYPT:PQC_KEM decrypt() called with encrypted_data length: {len(encrypted_data)}"
            )
            # The payload head can contain plaintext for legacy TESTDATA-form
            # files: render it through the redaction chokepoint only
            # (gitlab#304 security review, finding 4).
            logger.debug(debug_secret("DECRYPT:PQC_KEM encrypted_data head", encrypted_data[:50]))

        if not self.is_kem:
            raise ValueError("This method is only supported for KEM algorithms")

        if self.debug:
            logger.debug(f"DECRYPT:PQC_KEM Algorithm: {self.algorithm_name}")
            logger.debug(f"DECRYPT:PQC_KEM Private key length: {len(private_key)} bytes")
            logger.debug(f"DECRYPT:PQC_KEM Encrypted data length: {len(encrypted_data)} bytes")
            logger.debug(f"DECRYPT:PQC_KEM Symmetric encryption: {self.encryption_data}")

        # Initialize variables for later cleanup
        shared_secret = None
        symmetric_key = None

        try:
            # Import the KeyEncapsulation object
            with oqs.KeyEncapsulation(self.algorithm_name, private_key) as kem:
                # Determine size of encapsulated key
                # Some liboqs-python versions return 0 from struct properties;
                # fall back to kem.details dict which always works.
                kem_ciphertext_size = kem.length_ciphertext
                shared_secret_len = kem.length_shared_secret
                if kem_ciphertext_size == 0 and hasattr(kem, "details"):
                    kem_ciphertext_size = kem.details.get("length_ciphertext", 0)
                if shared_secret_len == 0 and hasattr(kem, "details"):
                    shared_secret_len = kem.details.get("length_shared_secret", 32)

                if self.debug:
                    logger.debug(f"DECRYPT:PQC_KEM encrypted_data length: {len(encrypted_data)}")
                    logger.debug(f"DECRYPT:PQC_KEM kem_ciphertext_size: {kem_ciphertext_size}")
                    logger.debug(
                        debug_secret("DECRYPT:PQC_KEM encrypted_data head", encrypted_data[:50])
                    )

                # SECURITY (CRIT-1 / issue #54): the legacy TESTDATA and
                # PQC_TEST_DATA formats bypass real encryption and authentication.
                # They are only honoured when the caller has explicitly opted in
                # via allow_legacy_testdata (constructor arg or env var); otherwise
                # a crafted file starting with these magic bytes would "decrypt"
                # to attacker-chosen plaintext with no key. When not opted in, the
                # data falls through to real KEM decapsulation, which authenticates.
                _legacy_testdata_header = b"PQC_TEST_DATA:"
                _legacy_testdata_marker = b"TESTDATA"
                _allow_legacy = (
                    getattr(self, "allow_legacy_testdata", False) or _env_allow_legacy_testdata()
                )

                if _allow_legacy and encrypted_data.startswith(_legacy_testdata_header):
                    logger.warning(
                        "DEPRECATION WARNING: Decrypting legacy PQC_TEST_DATA format. "
                        "This format bypasses real encryption and will be removed in a future version. "
                        "Re-encrypt this file with real PQC keys."
                    )
                    plaintext = encrypted_data[len(_legacy_testdata_header) :]
                    return plaintext

                elif _allow_legacy and encrypted_data.startswith(_legacy_testdata_marker):
                    logger.warning(
                        "DEPRECATION WARNING: Decrypting legacy TESTDATA format. "
                        "This format bypasses real encryption and will be removed in a future version. "
                        "Re-encrypt this file with real PQC keys."
                    )
                    data_len_bytes = encrypted_data[8:12]
                    data_len = int.from_bytes(data_len_bytes, byteorder="big")
                    if 0 <= data_len <= len(encrypted_data) - 12:
                        return encrypted_data[12 : 12 + data_len]
                    else:
                        return encrypted_data[12:]

                # Split the encrypted data into KEM ciphertext + symmetric payload
                encapsulated_key = encrypted_data[:kem_ciphertext_size]
                remaining_data = encrypted_data[kem_ciphertext_size:]

                if self.debug:
                    logger.debug(
                        debug_secret("DECRYPT:PQC_KEM encapsulated key head", encapsulated_key[:20])
                    )

                # Legacy TESTDATA embedded in encapsulated_key slot (opt-in only)
                if _allow_legacy and encapsulated_key.startswith(_legacy_testdata_marker):
                    logger.warning(
                        "DEPRECATION WARNING: Decrypting legacy TESTDATA format "
                        "(embedded in KEM ciphertext slot). "
                        "Re-encrypt this file with real PQC keys."
                    )
                    data_len_bytes = encapsulated_key[8:12]
                    if data_len_bytes == b"\xff\xff\xff\xff":
                        # Data stored after test nonce in remaining_data
                        test_nonce_pos = remaining_data.find(b"TESTNONCE123")
                        if test_nonce_pos != -1:
                            test_data_start = test_nonce_pos + 12
                            if test_data_start < len(remaining_data):
                                payload = remaining_data[test_data_start:]
                                if payload.startswith(_legacy_testdata_header):
                                    return payload[len(_legacy_testdata_header) :]
                    else:
                        data_len = int.from_bytes(data_len_bytes, byteorder="big")
                        if 0 <= data_len <= len(encapsulated_key) - 12:
                            return encapsulated_key[12 : 12 + data_len]

                # Standard format: remaining_data = nonce + ciphertext
                if len(remaining_data) < 12:
                    raise ValueError(
                        "Encrypted data too short: missing nonce. " "The file may be corrupted."
                    )

                nonce = remaining_data[:12]
                ciphertext = remaining_data[12:]

                # No need for debug output on nonce

                # Check if this is a simulated ciphertext (legacy format).
                # SECURITY (CRIT-3 / issue #65): simulation mode derives a weak
                # deterministic shared secret from largely public data. Like the
                # TESTDATA formats it is only honoured under the explicit
                # allow_legacy_testdata opt-in; otherwise a crafted SIMULATED_PQC
                # prefix would force an attacker-selectable downgrade on the normal
                # decrypt path. When not opted in, the header is treated as an
                # ordinary (bogus) KEM ciphertext and fails authentication.
                sim_header = b"SIMULATED_PQC_v1"
                simulation_detected = False

                if (
                    _allow_legacy
                    and len(encapsulated_key) >= len(sim_header)
                    and encapsulated_key[: len(sim_header)] == sim_header
                ):
                    simulation_detected = True

                # Initialize the shared secret with None to detect success
                shared_secret = None

                # SECURITY (CRIT-3): Simulation mode is only allowed for
                # backward-compatible DECRYPTION of legacy files.
                # New encryptions never use simulation mode.
                if simulation_detected:
                    # Legacy simulation mode detected - warn prominently
                    logger.warning(
                        "SECURITY WARNING: This file was encrypted with weak "
                        "simulation mode (deterministic shared secret). "
                        "Re-encrypt this file with real PQC keys for proper security."
                    )
                    if not self.quiet:
                        eprint(
                            "SECURITY WARNING: Decrypting legacy simulation-mode file. "
                            "This mode uses a weak deterministic secret. "
                            "Re-encrypt with real PQC keys."
                        )
                    # Use the legacy deterministic approach for decryption only
                    with SecureBytes() as secure_input:
                        secure_input.extend(encapsulated_key)
                        secure_input.extend(public_key_part(private_key))
                        shared_secret = SecureBytes(
                            hashlib.sha256(secure_input).digest()[:shared_secret_len]
                        )
                else:
                    # Standard KEM decapsulation (production path). The
                    # binding's bytes result is an unavoidable residual
                    # (gitlab#329); copy it into a SecureBytes at once and drop
                    # the bytes reference so every later wipe is a real
                    # in-place wipe (gitlab#379).
                    try:
                        raw_shared_secret = kem.decap_secret(encapsulated_key)
                        shared_secret = SecureBytes(raw_shared_secret)
                        del raw_shared_secret
                    except Exception as e1:
                        if self.debug:
                            logger.debug(f"decap_secret failed: {e1}")

                        # Try decaps_cb if available as alternative API
                        if hasattr(kem, "decaps_cb") and callable(kem.decaps_cb):
                            shared_secret_buffer = bytearray(shared_secret_len)
                            try:
                                result = kem.decaps_cb(
                                    shared_secret_buffer, encapsulated_key, private_key
                                )
                                if result == 0:  # Success
                                    # Keep it wipeable: SecureBytes instead of
                                    # the former immutable bytes() copy
                                    # (gitlab#379).
                                    shared_secret = SecureBytes(shared_secret_buffer)
                            except Exception as e2:
                                if self.debug:
                                    logger.debug(f"decaps_cb failed: {e2}")
                            finally:
                                # the out-parameter may hold the secret even if the
                                # callback raised (gitlab#379 review)
                                secure_memzero(shared_secret_buffer)

                    # SECURITY (CRIT-3): Do NOT fall back to simulation mode
                    # when real decapsulation fails. Raise an error instead.
                    if shared_secret is None:
                        raise ValueError(
                            "KEM decapsulation failed. Unable to recover shared secret. "
                            "The file may be corrupted or the wrong private key was provided."
                        )

                # No need to log shared secret details

                # Derive the symmetric key using secure memory operations. The
                # shared secret already lives in a SecureBytes (both the
                # production and the legacy simulation branch above); the
                # former "convert to bytes" step and the
                # bytes(secure_shared_secret) copies handed to SHA-256 / HKDF
                # each left an unwiped copy of the shared secret in the heap
                # (gitlab#379). Both KDFs take the bytearray-backed container
                # directly; the `with` wipes it as soon as the key is derived,
                # and the `finally` below is then an idempotent second wipe.
                with shared_secret as secure_shared_secret:
                    if legacy_kem_kdf:
                        symmetric_key = SecureBytes(hashlib.sha256(secure_shared_secret).digest())
                    else:
                        symmetric_key = SecureBytes(
                            self._derive_symmetric_key(
                                secure_shared_secret,
                                kem_ciphertext=encapsulated_key,
                            )
                        )

                # Get the encryption_data from the metadata if available
                metadata_encryption_data = None
                if file_contents:
                    try:
                        # Try to extract encryption_data from metadata
                        import base64
                        import json

                        # Common metadata extraction pattern for our file format
                        parts = file_contents.split(b":", 1)
                        if len(parts) > 1 and len(parts[0]) > 0:
                            try:
                                metadata_json = base64.b64decode(parts[0]).decode("utf-8")
                                metadata = json.loads(metadata_json)
                                if isinstance(metadata, dict):
                                    # Check v5 format first (nested encryption section)
                                    if "encryption" in metadata and isinstance(
                                        metadata["encryption"], dict
                                    ):
                                        metadata_encryption_data = metadata["encryption"].get(
                                            "encryption_data"
                                        )
                                    # Then check for top-level field (older formats)
                                    elif "encryption_data" in metadata:
                                        metadata_encryption_data = metadata["encryption_data"]
                            except Exception as e:
                                if not self.quiet:
                                    eprint(
                                        f"Error extracting encryption_data from metadata: {sanitize_for_display(str(e)):.200}"
                                    )
                    except Exception as e:
                        # Ignore extraction errors
                        pass

                # Validate encryption_data against metadata if available
                if metadata_encryption_data and self.encryption_data != metadata_encryption_data:
                    if not self.quiet:
                        eprint(
                            "Error: Encryption data mismatch - provided "
                            f"'{sanitize_for_display(str(self.encryption_data)):.40}' but metadata "
                            f"has '{sanitize_for_display(str(metadata_encryption_data)):.40}'"
                        )
                    raise ValueError(
                        "Encryption data algorithm mismatch: provided "
                        f"'{sanitize_for_display(str(self.encryption_data)):.40}' but metadata has "
                        f"'{sanitize_for_display(str(metadata_encryption_data)):.40}'"
                    )

                # Select the appropriate cipher based on encryption_data
                if self.encryption_data == "aes-gcm":
                    cipher = self.AESGCM(symmetric_key)
                elif self.encryption_data == "chacha20-poly1305":
                    cipher = self.ChaCha20Poly1305(symmetric_key)
                elif self.encryption_data == "xchacha20-poly1305":
                    # Use the custom XChaCha20Poly1305 implementation from crypt_core
                    try:
                        from openssl_encrypt.modules.crypt_core import XChaCha20Poly1305

                        cipher = XChaCha20Poly1305(symmetric_key)
                    except ImportError as e:
                        if not self.quiet:
                            eprint(
                                f"XChaCha20Poly1305 not available ({e}), falling back to ChaCha20Poly1305"
                            )
                        cipher = self.ChaCha20Poly1305(symmetric_key)
                    except Exception as e:
                        if not self.quiet:
                            eprint(
                                f"XChaCha20Poly1305 creation failed ({e}), falling back to ChaCha20Poly1305"
                            )
                        cipher = self.ChaCha20Poly1305(symmetric_key)
                elif self.encryption_data == "aes-gcm-siv":
                    cipher = self.AESGCMSIV(symmetric_key)
                elif self.encryption_data == "aes-siv":
                    cipher = self.AESSIV(symmetric_key)
                elif self.encryption_data == "aes-ocb3":
                    cipher = self.AESOCB3(symmetric_key)
                else:
                    # gitlab#363: fail closed (see encrypt)
                    cipher = self._aes_gcm_for_w24_alias_or_refuse(symmetric_key, "decryption")
                # SECURITY (CRIT-1): Empty ciphertext recovery and negative
                # test pattern detection have been removed from production code.
                if len(ciphertext) == 0:
                    raise ValueError(
                        "Decryption failed: empty ciphertext. "
                        "The file may be corrupted or was encrypted with legacy test mode."
                    )

                # Decrypt using the selected AEAD cipher
                from cryptography.exceptions import InvalidTag

                from .crypt_errors import AuthenticationError

                try:
                    with SecureBytes() as secure_plaintext:
                        # AES-SIV has a different API: decrypt(data, [associated_data])
                        if self.encryption_data == "aes-siv":
                            aad_list = [nonce]
                            if aad:
                                aad_list.append(aad)
                            decrypted = cipher.decrypt(ciphertext, aad_list)
                        else:
                            decrypted = cipher.decrypt(nonce, ciphertext, aad)
                        secure_plaintext.extend(decrypted)
                        # Zero out the intermediate decrypted data
                        if isinstance(decrypted, bytearray):
                            secure_memzero(decrypted)
                        if self.debug:
                            logger.debug(f"Decryption successful, length: {len(secure_plaintext)}")
                        return bytes(secure_plaintext)

                except (InvalidTag, AuthenticationError) as e:
                    # SECURITY (CRIT-2): No fallback to unauthenticated ciphers.
                    # gitlab#116 [LOW-4]: classify ONLY structural auth-failure
                    # types (InvalidTag from the pyca AEADs, AuthenticationError
                    # from the custom XChaCha wrapper). Structural errors such
                    # as "Ciphertext too short" propagate unchanged and never
                    # trigger the legacy-KDF retry, matching decrypt()'s
                    # documented contract.
                    logger.warning(
                        "AEAD decryption failed. No fallback to unauthenticated "
                        "ciphers is permitted."
                    )
                    raise PQCAuthenticationError("Decryption failed: authentication error") from e
        except Exception as e:
            if not self.quiet:
                eprint(f"Error in post-quantum decryption: {sanitize_for_display(str(e)):.200}")
            if "kem" in locals():
                if not self.quiet:
                    eprint(f"Available methods on KEM object: {dir(kem)}")
            raise
        finally:
            # Clean up sensitive data
            if shared_secret:
                secure_memzero(shared_secret)
            if symmetric_key:
                secure_memzero(symmetric_key)
