#!/usr/bin/env python3
"""
Post-Quantum Cryptography Integration with liboqs

This module provides integration with the Open Quantum Safe (OQS) liboqs library
through its Python bindings, enabling support for additional post-quantum
algorithms beyond our current ML-KEM (Kyber) implementation.

Dependencies:
- liboqs-python (pip install liboqs)
"""

import hashlib
import logging
import os
import secrets
import sys
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple, Union, cast

from .crypt_utils import eprint

# Configure logger
logger = logging.getLogger(__name__)

# Try to import liboqs, with graceful fallback
try:
    import oqs

    LIBOQS_AVAILABLE = True
except ImportError:
    LIBOQS_AVAILABLE = False
    oqs = None  # type: ignore

# Environment variable to control initialization messages
LIBOQS_QUIET = os.environ.get("LIBOQS_QUIET", "").lower() in ("1", "true", "yes", "on")


class PQAlgorithm(Enum):
    """
    Enumeration of supported post-quantum algorithms.
    Includes both our native implementations and liboqs-supported algorithms.
    """

    # Key Encapsulation Mechanisms (KEMs)
    # ML-KEM (formerly Kyber) - FIPS 203
    ML_KEM_512 = "ML-KEM-512"  # Level 1 (AES-128 equivalent)
    ML_KEM_768 = "ML-KEM-768"  # Level 3 (AES-192 equivalent)
    ML_KEM_1024 = "ML-KEM-1024"  # Level 5 (AES-256 equivalent)

    # Legacy Kyber names (kept for backward compatibility)
    KYBER_512 = "Kyber512"
    KYBER_768 = "Kyber768"
    KYBER_1024 = "Kyber1024"

    # HQC - NIST selection March 2025, standard forthcoming
    HQC_128 = "HQC-128"  # Level 1
    HQC_192 = "HQC-192"  # Level 3
    HQC_256 = "HQC-256"  # Level 5

    # Digital Signature Algorithms (DSAs)
    # ML-DSA (formerly Dilithium) - FIPS 204
    ML_DSA_44 = "ML-DSA-44"  # Level 1
    ML_DSA_65 = "ML-DSA-65"  # Level 3
    ML_DSA_87 = "ML-DSA-87"  # Level 5

    # SLH-DSA (formerly SPHINCS+) - FIPS 205
    SLH_DSA_SHA2_128F = "SLH-DSA-SHA2-128F"  # Level 1
    SLH_DSA_SHA2_192F = "SLH-DSA-SHA2-192F"  # Level 3
    SLH_DSA_SHA2_256F = "SLH-DSA-SHA2-256F"  # Level 5

    # FN-DSA (formerly Falcon) - FIPS 206 (forthcoming)
    FN_DSA_512 = "FN-DSA-512"  # Level 1
    FN_DSA_1024 = "FN-DSA-1024"  # Level 5 (no middle level defined)

    # Additional signature algorithms (NIST Round 2 candidates)
    # MAYO (Multivariate Oil-and-Vinegar signature scheme)
    MAYO_1 = "MAYO-1"  # Level 1
    MAYO_2 = "MAYO-2"  # Level 1 (different parameters)
    MAYO_3 = "MAYO-3"  # Level 3
    MAYO_5 = "MAYO-5"  # Level 5

    # CROSS (Codes and Restricted Objects Signature Scheme)
    CROSS_128 = "CROSS-128"  # Level 1
    CROSS_192 = "CROSS-192"  # Level 3
    CROSS_256 = "CROSS-256"  # Level 5


# Mapping from our enum values to liboqs algorithm names
LIBOQS_ALGORITHM_MAPPING: Dict[str, str] = {
    # KEMs
    # gitlab#365: liboqs enables the hyphenated FIPS names, not ML_KEM_*/ML_DSA_*
    "ML-KEM-512": "ML-KEM-512",
    "ML-KEM-768": "ML-KEM-768",
    "ML-KEM-1024": "ML-KEM-1024",
    "Kyber512": "Kyber512",  # Legacy names still supported in liboqs
    "Kyber768": "Kyber768",
    "Kyber1024": "Kyber1024",
    "HQC-128": "HQC-128",
    "HQC-192": "HQC-192",
    "HQC-256": "HQC-256",
    # Signatures
    "ML-DSA-44": "ML-DSA-44",
    "ML-DSA-65": "ML-DSA-65",
    "ML-DSA-87": "ML-DSA-87",
    # liboqs still ships SLH-DSA under the SPHINCS+ round-3 "simple" names
    "SLH-DSA-SHA2-128F": "SPHINCS+-SHA2-128f-simple",
    "SLH-DSA-SHA2-192F": "SPHINCS+-SHA2-192f-simple",
    "SLH-DSA-SHA2-256F": "SPHINCS+-SHA2-256f-simple",
    "FN-DSA-512": "Falcon-512",
    "FN-DSA-1024": "Falcon-1024",
    # MAYO and CROSS signature algorithms
    "MAYO-1": "MAYO-1",
    "MAYO-2": "MAYO-2",
    "MAYO-3": "MAYO-3",
    "MAYO-5": "MAYO-5",
    "CROSS-128": "cross-rsdp-128-balanced",
    "CROSS-192": "cross-rsdp-192-balanced",
    "CROSS-256": "cross-rsdp-256-balanced",
}


def check_liboqs_support(quiet: bool = False) -> Tuple[bool, Optional[str], List[str]]:
    """
    Check if liboqs is available and which algorithms are supported.

    Args:
        quiet: Whether to suppress output messages

    Returns:
        tuple: (is_available, version, supported_algorithms)
    """
    # Respect both parameter and environment variable
    should_be_quiet = quiet or LIBOQS_QUIET

    if not LIBOQS_AVAILABLE:
        if not should_be_quiet:
            logger.warning("liboqs-python is not available. Install with: pip install liboqs")
        return False, None, []

    try:
        # Get liboqs version
        version = oqs.get_version() if hasattr(oqs, "get_version") else "unknown"

        # Get supported algorithms
        supported_algorithms = []

        # Check KEM algorithms
        if hasattr(oqs, "get_enabled_kem_mechanisms"):
            supported_algorithms.extend(oqs.get_enabled_kem_mechanisms())

        # Check signature algorithms
        if hasattr(oqs, "get_enabled_sig_mechanisms"):
            supported_algorithms.extend(oqs.get_enabled_sig_mechanisms())

        # Log available algorithms if not quiet
        if not should_be_quiet:
            logger.info(
                f"liboqs version {version} available with {len(supported_algorithms)} algorithms"
            )
            logger.info(f"Supported algorithms: {', '.join(supported_algorithms)}")

        return True, version, supported_algorithms
    except Exception as e:
        if not should_be_quiet:
            logger.error(f"Error checking liboqs support: {e}")
        return False, None, []


def _expected_length(details, field: str) -> int:
    """Return the expected byte length liboqs reports for a field, or 0.

    0 means 'unknown / not enforced' — some algorithms report 0 for some
    fields (e.g. the HQC length_ciphertext quirk), in which case callers
    must skip the check rather than reject everything.
    """
    try:
        value = details.get(field, 0)
        return int(value) if value else 0
    except (TypeError, ValueError, AttributeError):
        return 0


def _validate_pq_input(name: str, data, expected: int, exact: bool = True) -> None:
    """Pre-validate a KEM/DSA input before it reaches liboqs (#107).

    liboqs performs its own internal validation, but rejecting obviously
    malformed inputs here is defense in depth: a clean ValueError instead
    of whatever the C library does with an unexpected buffer.

    Args:
        name: Human-readable input name for the error message
        data: The input to validate (must be bytes-like)
        expected: Expected length from liboqs details (0 = don't enforce)
        exact: If True the length must match exactly; if False it must be
            between 1 and expected (variable-length signatures)

    Raises:
        ValueError: If the input is not bytes-like or has a bad length
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ValueError(f"{name} must be a bytes-like object, got {type(data).__name__}")
    if expected <= 0:
        return
    length = len(data)
    if exact:
        if length != expected:
            raise ValueError(f"{name} has invalid length {length} (expected {expected} bytes)")
    elif not 0 < length <= expected:
        raise ValueError(f"{name} has invalid length {length} (expected 1..{expected} bytes)")


class PQEncapsulator:
    """
    Wrapper class for post-quantum key encapsulation mechanisms (KEMs)
    using liboqs.
    """

    def __init__(self, algorithm: Union[PQAlgorithm, str], quiet: bool = False):
        """
        Initialize a post-quantum KEM wrapper.

        Args:
            algorithm: The post-quantum algorithm to use
            quiet: Whether to suppress output messages

        Raises:
            ImportError: If liboqs is not available
            ValueError: If the algorithm is not supported
        """
        # Check if liboqs is available
        if not LIBOQS_AVAILABLE:
            raise ImportError(
                "liboqs-python is required for additional post-quantum algorithms. "
                "Install with: pip install liboqs"
            )

        # Convert algorithm to string if it's an enum
        if isinstance(algorithm, PQAlgorithm):
            algorithm_str = algorithm.value
        else:
            algorithm_str = algorithm

        # Map our algorithm name to liboqs algorithm name
        if algorithm_str in LIBOQS_ALGORITHM_MAPPING:
            liboqs_algorithm = LIBOQS_ALGORITHM_MAPPING[algorithm_str]
        else:
            # Try to use the algorithm name directly
            liboqs_algorithm = algorithm_str

        # Check if the algorithm is supported by liboqs
        supported_algorithms = check_liboqs_support(quiet=True)[2]
        if liboqs_algorithm not in supported_algorithms:
            raise ValueError(
                f"Algorithm '{liboqs_algorithm}' is not supported by liboqs. "
                f"Supported algorithms: {', '.join(supported_algorithms)}"
            )

        self.algorithm = algorithm_str
        self.liboqs_algorithm = liboqs_algorithm
        self.quiet = quiet

        # Initialize KEM
        self.kem = oqs.KeyEncapsulation(liboqs_algorithm)

        if not quiet:
            logger.info(f"Initialized {algorithm_str} encapsulator using liboqs")

    def generate_keypair(self) -> Tuple[bytes, bytes]:
        """
        Generate a key pair for the KEM.

        Returns:
            tuple: (public_key, secret_key)
        """
        public_key = self.kem.generate_keypair()
        secret_key = self.kem.export_secret_key()
        return public_key, secret_key

    def encapsulate(self, public_key: bytes) -> Tuple[bytes, bytes]:
        """
        Encapsulate a shared secret using the public key.

        Args:
            public_key: The public key to use for encapsulation

        Returns:
            tuple: (ciphertext, shared_secret)

        Raises:
            ValueError: If the public key is not bytes-like or has the
                wrong length for this algorithm (#107)
        """
        _validate_pq_input(
            "KEM public key",
            public_key,
            _expected_length(self.kem.details, "length_public_key"),
        )
        ciphertext, shared_secret = self.kem.encap_secret(public_key)
        return ciphertext, shared_secret

    def decapsulate(self, ciphertext: bytes, secret_key: Optional[bytes] = None) -> bytes:
        """
        Decapsulate a shared secret using the secret key.

        Args:
            ciphertext: The ciphertext to decapsulate
            secret_key: The secret key to use (if not provided during initialization)

        Returns:
            bytes: The shared secret

        Raises:
            ValueError: If the ciphertext or secret key is not bytes-like
                or has the wrong length for this algorithm (#107)
        """
        _validate_pq_input(
            "KEM ciphertext",
            ciphertext,
            _expected_length(self.kem.details, "length_ciphertext"),
        )
        if secret_key is not None:
            _validate_pq_input(
                "KEM secret key",
                secret_key,
                _expected_length(self.kem.details, "length_secret_key"),
            )
            # Create a new KEM instance with the secret key for decapsulation
            # Use a completely isolated approach to prevent segfaults
            kem_with_secret = None
            freed = False
            try:
                kem_with_secret = oqs.KeyEncapsulation(self.liboqs_algorithm, secret_key)
                shared_secret = kem_with_secret.decap_secret(ciphertext)
                freed = True
                kem_with_secret.free()
                return shared_secret
            except Exception:
                # Clean up and raise a completely new exception without any references
                # to the original oqs objects that might cause segfaults.
                # OQS_KEM_free is not idempotent: never free twice (gitlab#369 review)
                if kem_with_secret is not None and not freed:
                    freed = True
                    try:
                        kem_with_secret.free()
                    except Exception:  # nosec B110 - cleanup on the error path
                        pass
                # Create a clean RuntimeError without chaining to avoid oqs object references
                raise RuntimeError("Can not decapsulate secret")
        else:
            # Use the existing KEM instance (secret key should already be set)
            shared_secret = self.kem.decap_secret(ciphertext)
            return shared_secret

    def close(self) -> None:
        """Free the native KEM object exactly once (gitlab#381).

        ``generate_keypair`` leaves the secret key in the binding's buffer
        for as long as this object lives; ``free()`` cleanses it.
        ``OQS_KEM_free`` is not idempotent, so the attribute is cleared
        before the call and a second ``close()`` does nothing.
        """
        # pop is one step: two threads closing at once cannot both free it
        kem = self.__dict__.pop("kem", None)
        self.__dict__.setdefault("kem", None)
        if kem is None:
            return
        try:
            kem.free()
        except Exception:  # nosec B110 - cleanup must not raise
            pass

    def __enter__(self) -> "PQEncapsulator":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def __del__(self) -> None:
        """Clean up resources when the object is destroyed."""
        try:
            self.close()
        except Exception:  # nosec B110 - interpreter shutdown
            pass


class PQSigner:
    """
    Wrapper class for post-quantum digital signature algorithms (DSAs)
    using liboqs.
    """

    def __init__(self, algorithm: Union[PQAlgorithm, str], quiet: bool = False):
        """
        Initialize a post-quantum DSA wrapper.

        Args:
            algorithm: The post-quantum algorithm to use
            quiet: Whether to suppress output messages

        Raises:
            ImportError: If liboqs is not available
            ValueError: If the algorithm is not supported
        """
        # Check if liboqs is available
        if not LIBOQS_AVAILABLE:
            raise ImportError(
                "liboqs-python is required for additional post-quantum algorithms. "
                "Install with: pip install liboqs"
            )

        # Convert algorithm to string if it's an enum
        if isinstance(algorithm, PQAlgorithm):
            algorithm_str = algorithm.value
        else:
            algorithm_str = algorithm

        # Map our algorithm name to liboqs algorithm name
        if algorithm_str in LIBOQS_ALGORITHM_MAPPING:
            liboqs_algorithm = LIBOQS_ALGORITHM_MAPPING[algorithm_str]
        else:
            # Try to use the algorithm name directly
            liboqs_algorithm = algorithm_str

        # Check if the algorithm is supported by liboqs
        supported_algorithms = check_liboqs_support(quiet=True)[2]
        if liboqs_algorithm not in supported_algorithms:
            raise ValueError(
                f"Algorithm '{liboqs_algorithm}' is not supported by liboqs. "
                f"Supported algorithms: {', '.join(supported_algorithms)}"
            )

        self.algorithm = algorithm_str
        self.liboqs_algorithm = liboqs_algorithm
        self.quiet = quiet

        # Initialize Signature
        self.sig = oqs.Signature(liboqs_algorithm)

        if not quiet:
            logger.info(f"Initialized {algorithm_str} signer using liboqs")

    def generate_keypair(self) -> Tuple[bytes, bytes]:
        """
        Generate a key pair for the DSA.

        Returns:
            tuple: (public_key, secret_key)
        """
        public_key = self.sig.generate_keypair()
        secret_key = self.sig.export_secret_key()
        return public_key, secret_key

    def sign(self, message: bytes, secret_key: Optional[bytes] = None) -> bytes:
        """
        Sign a message using the secret key.

        Args:
            message: The message to sign
            secret_key: The secret key to use (if not provided during initialization)

        Returns:
            bytes: The signature

        Raises:
            ValueError: If the secret key is not bytes-like or has the
                wrong length for this algorithm (#107)
        """
        if secret_key is not None:
            _validate_pq_input(
                "DSA secret key",
                secret_key,
                _expected_length(self.sig.details, "length_secret_key"),
            )
            # liboqs-python takes the secret key at construction; the old
            # import_secret_key() no longer exists (gitlab#365)
            signer = oqs.Signature(self.liboqs_algorithm, secret_key)
            try:
                return signer.sign(message)
            finally:
                signer.free()  # cleanse the key copy inside the binding
        signature = self.sig.sign(message)
        return signature

    def verify(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
        """
        Verify a signature using the public key.

        Args:
            message: The message that was signed
            signature: The signature to verify
            public_key: The public key to use for verification

        Returns:
            bool: True if the signature is valid, False otherwise

        Raises:
            ValueError: If the signature or public key is not bytes-like
                or has an impossible length for this algorithm (#107)
        """
        _validate_pq_input(
            "DSA public key",
            public_key,
            _expected_length(self.sig.details, "length_public_key"),
        )
        # Signatures may be variable-length (e.g. Falcon); length_signature
        # is the maximum, so enforce 1..max rather than an exact match.
        _validate_pq_input(
            "DSA signature",
            signature,
            _expected_length(self.sig.details, "length_signature"),
            exact=False,
        )
        return self.sig.verify(message, signature, public_key)

    def close(self) -> None:
        """Free the native signature object exactly once (gitlab#381).

        ``generate_keypair`` leaves the secret key in the binding's buffer
        for as long as this object lives; ``free()`` cleanses it.
        ``OQS_SIG_free`` is not idempotent, so the attribute is cleared
        before the call and a second ``close()`` does nothing.
        """
        # pop is one step: two threads closing at once cannot both free it
        sig = self.__dict__.pop("sig", None)
        self.__dict__.setdefault("sig", None)
        if sig is None:
            return
        try:
            sig.free()
        except Exception:  # nosec B110 - cleanup must not raise
            pass

    def __enter__(self) -> "PQSigner":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def __del__(self) -> None:
        """Clean up resources when the object is destroyed."""
        try:
            self.close()
        except Exception:  # nosec B110 - interpreter shutdown
            pass


# Simple usage example
def example_usage():
    """Example usage of the PQ algorithm wrappers."""
    # Check if liboqs is available
    available, version, algorithms = check_liboqs_support()
    if not available:
        eprint("liboqs is not available. Install with: pip install liboqs")
        return

    eprint(f"liboqs version {version} available")
    eprint(f"Supported algorithms: {', '.join(algorithms[:5])}... (and {len(algorithms)-5} more)")

    # Example with KEM
    try:
        # Try with ML-KEM-512 first
        algorithm = "ML-KEM-512" if "ML_KEM_512" in algorithms else "Kyber512"
        eprint(f"\nTesting KEM with {algorithm}:")

        kem = PQEncapsulator(algorithm)

        # Generate a key pair
        public_key, secret_key = kem.generate_keypair()
        eprint(
            f"  Generated key pair: public key size={len(public_key)} bytes, "
            f"secret key size={len(secret_key)} bytes"
        )

        # Encapsulate a shared secret
        ciphertext, shared_secret = kem.encapsulate(public_key)
        eprint(
            f"  Encapsulated shared secret: ciphertext size={len(ciphertext)} bytes, "
            f"shared secret size={len(shared_secret)} bytes"
        )

        # Decapsulate the shared secret
        decapsulated_secret = kem.decapsulate(ciphertext, secret_key)
        eprint(f"  Decapsulated shared secret: size={len(decapsulated_secret)} bytes")

        # Verify that the shared secrets match
        if shared_secret == decapsulated_secret:
            eprint("  Success: Shared secrets match!")
        else:
            eprint("  Error: Shared secrets do not match!")
    except Exception as e:
        eprint(f"  Error testing KEM: {e}")

    # Example with DSA
    try:
        # Try with ML-DSA-44 first
        algorithm = "ML-DSA-44" if "ML_DSA_44" in algorithms else "Dilithium2"
        eprint(f"\nTesting DSA with {algorithm}:")

        dsa = PQSigner(algorithm)

        # Generate a key pair
        public_key, secret_key = dsa.generate_keypair()
        eprint(
            f"  Generated key pair: public key size={len(public_key)} bytes, "
            f"secret key size={len(secret_key)} bytes"
        )

        # Sign a message
        message = b"Hello, post-quantum world!"
        signature = dsa.sign(message, secret_key)
        eprint(f"  Signed message: signature size={len(signature)} bytes")

        # Verify the signature
        is_valid = dsa.verify(message, signature, public_key)
        eprint(f"  Signature verification: {'Valid' if is_valid else 'Invalid'}")

        # Try verifying with a modified message
        modified_message = b"Hello, post-quantum world!!"
        is_valid = dsa.verify(modified_message, signature, public_key)
        eprint(
            f"  Modified message verification: {'Valid' if is_valid else 'Invalid'} (should be Invalid)"
        )
    except Exception as e:
        eprint(f"  Error testing DSA: {e}")


if __name__ == "__main__":
    example_usage()
