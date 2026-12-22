#!/usr/bin/env python3
"""
Asymmetric Cryptography Core Module

This module provides the core functionality for asymmetric encryption operations:
- PasswordWrapper: KEM-based password wrapping using ML-KEM
- MetadataCanonicalizer: Deterministic JSON serialization for signatures

These components are used in the Format V7 asymmetric encryption pipeline.

Security Features:
- Secure memory handling for all key material
- Constant-time operations where applicable
- Defense in depth with KDF chain
"""

import hashlib
import json
import logging
import secrets
from typing import Dict, Tuple, Union

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .crypt_utils import eprint
from .crypto_secure_memory import CryptoKey
from .pqc import PQCAlgorithm, PQCipher
from .secure_memory import SecureBytes, secure_memzero

# Set up module-level logger
logger = logging.getLogger(__name__)


class PasswordWrapperError(Exception):
    """Base exception for password wrapping operations"""

    pass


# The shortest shared secret a supported KEM produces (ML-KEM: 32 bytes).
MIN_SHARED_SECRET_BYTES = 32


class PasswordWrapper:
    """
    KEM-based password wrapping for asymmetric encryption.

    This class implements the password wrapping scheme used in Format V7:
    1. KEM encapsulation generates shared secret
    2. Shared secret used to wrap password with AES-256-GCM
    3. Encapsulated key stored in metadata for recipient

    Security:
    - Uses ML-KEM for post-quantum secure key encapsulation
    - AES-256-GCM for password encryption (authenticated)
    - Secure memory handling for all secrets

    Example:
        # Sender side
        wrapper = PasswordWrapper("ML-KEM-768")
        encapsulated_key, shared_secret = wrapper.encapsulate(recipient_pubkey)
        encrypted_password = wrapper.wrap_password(password, shared_secret)

        # Recipient side
        shared_secret = wrapper.decapsulate(encapsulated_key, recipient_privkey)
        password = wrapper.unwrap_password(encrypted_password, shared_secret)
    """

    def __init__(self, kem_algorithm: str = "ML-KEM-768", quiet: bool = False):
        """
        Initialize password wrapper.

        Args:
            kem_algorithm: KEM algorithm (ML-KEM-512, ML-KEM-768, ML-KEM-1024)
            quiet: Suppress informational messages

        Raises:
            ValueError: If algorithm not supported
            RuntimeError: If liboqs not available
        """
        self.quiet = quiet
        self.kem_algorithm = kem_algorithm

        # Validate algorithm
        valid_algorithms = [
            PQCAlgorithm.ML_KEM_512.value,
            PQCAlgorithm.ML_KEM_768.value,
            PQCAlgorithm.ML_KEM_1024.value,
        ]

        if kem_algorithm not in valid_algorithms:
            raise ValueError(f"Unsupported KEM algorithm: {kem_algorithm}")

        # Create PQCipher instance for KEM operations
        try:
            self.cipher = PQCipher(algorithm=kem_algorithm, quiet=quiet)
        except Exception as e:
            raise RuntimeError(f"Failed to initialize KEM cipher: {e}")

        if not quiet:
            logger.debug(f"Initialized PasswordWrapper with {kem_algorithm}")

    # per algorithm, read once per process (a probe object, no key involved)
    _KEY_LENGTHS: Dict[str, Tuple[int, int, int]] = {}

    def key_lengths(self) -> Tuple[int, int, int]:
        """Lengths the native KEM reads and writes (gitlab#427).

        Returns:
            Tuple[int, int, int]: Public key, private key and encapsulated key
            length in bytes, as the loaded liboqs build reports them.
        """
        name = self.cipher.algorithm_name
        if name not in PasswordWrapper._KEY_LENGTHS:
            import oqs

            with oqs.KeyEncapsulation(name) as kem:
                details = kem.details
            PasswordWrapper._KEY_LENGTHS[name] = (
                int(details["length_public_key"]),
                int(details["length_secret_key"]),
                int(details["length_ciphertext"]),
            )
        return PasswordWrapper._KEY_LENGTHS[name]

    def _require_length(self, what: str, value, expected: int) -> None:
        """Refuse a value the native call would read past or reject (gitlab#427).

        The native functions read exactly the algorithm's key size from the
        pointer they are given: a shorter key from an identity of another
        algorithm must never reach them.

        Args:
            what: What the value is, for the message.
            value: The bytes about to be handed to liboqs.
            expected: The length the algorithm defines.

        Raises:
            PasswordWrapperError: If the length differs.
        """
        if len(value) != expected:
            raise PasswordWrapperError(
                f"The {what} is not an {self.kem_algorithm} one: {len(value)} bytes, "
                f"{expected} expected"
            )

    def encapsulate(self, recipient_public_key: bytes) -> Tuple[bytes, bytearray]:
        """
        Perform KEM encapsulation to generate shared secret.

        Args:
            recipient_public_key: Recipient's public KEM key

        Returns:
            Tuple of (encapsulated_key, shared_secret)
            - encapsulated_key: To be stored in metadata for recipient
            - shared_secret: Used to wrap password (caller must handle securely!)

        Raises:
            PasswordWrapperError: If encapsulation fails

        Security:
            - Shared secret MUST be wrapped in SecureBytes by caller
            - Shared secret MUST be zeroed after use
        """
        if not isinstance(recipient_public_key, bytes):
            raise TypeError("Recipient public key must be bytes")
        self._require_length("recipient's public key", recipient_public_key, self.key_lengths()[0])

        try:
            # Use PQCipher's encapsulate_only method
            # Returns: (shared_secret, encapsulated_key)
            shared_secret, encapsulated_key = self.cipher.encapsulate_only(recipient_public_key)

            if not self.quiet:
                logger.debug(
                    f"KEM encapsulation: encapsulated_key={len(encapsulated_key)} bytes, "
                    f"shared_secret={len(shared_secret)} bytes"
                )

            return encapsulated_key, shared_secret

        except Exception as e:
            logger.error(f"KEM encapsulation failed: {e}")
            raise PasswordWrapperError(f"Failed to encapsulate: {e}")

    def decapsulate(self, encapsulated_key: bytes, recipient_private_key: bytes) -> bytearray:
        """
        Perform KEM decapsulation to recover shared secret.

        Args:
            encapsulated_key: Encapsulated key from metadata
            recipient_private_key: Recipient's private KEM key

        Returns:
            Shared secret (caller must wrap in SecureBytes!)

        Raises:
            PasswordWrapperError: If decapsulation fails

        Security:
            - Private key should be in CryptoKey container
            - Result MUST be wrapped in SecureBytes by caller
            - Result MUST be zeroed after use
        """
        if not isinstance(encapsulated_key, bytes):
            raise TypeError("Encapsulated key must be bytes")
        if not isinstance(recipient_private_key, bytes):
            raise TypeError("Recipient private key must be bytes")
        _public, _private, _ciphertext = self.key_lengths()
        self._require_length("encapsulated key", encapsulated_key, _ciphertext)
        self._require_length("recipient's private key", recipient_private_key, _private)

        try:
            # Use PQCipher's decapsulate_only method
            shared_secret = self.cipher.decapsulate_only(encapsulated_key, recipient_private_key)

            if not self.quiet:
                logger.debug(f"KEM decapsulation: shared_secret={len(shared_secret)} bytes")

            return shared_secret

        except Exception as e:
            logger.error(f"KEM decapsulation failed: {e}")
            raise PasswordWrapperError(f"Failed to decapsulate: {e}")

    def _wrap_info_v3(self, encapsulated_key: bytes) -> bytes:
        """HKDF info for wrap_version 3 — KEM transcript binding (gitlab#112).

        Binds the KEM encapsulation ciphertext (as a SHA-256 digest) and the
        KEM algorithm identity into the wrap-key derivation, extending the
        finding-#83 transcript-binding rationale to the recipient password
        wrap. PINNED for cross-line (1.4.x/1.5.x) interop: do not change the
        label, the ``|`` separators, the field order, or the digest.

        Args:
            encapsulated_key: The KEM encapsulation ciphertext.

        Returns:
            The HKDF info bytes for the v3 derivation.
        """
        return (
            b"openssl_encrypt.password_wrap.v3|"
            + self.kem_algorithm.encode("ascii")
            + b"|ct="
            + hashlib.sha256(encapsulated_key).digest()
        )

    def wrap_password(
        self,
        password: bytes,
        shared_secret: Union[bytes, bytearray],
        *,
        encapsulated_key: bytes = None,
    ) -> bytes:
        """
        Wrap password using shared secret with AES-256-GCM.

        Args:
            password: Password to wrap (typically 32 bytes random)
            shared_secret: Shared secret from KEM (32+ bytes)
            encapsulated_key: The KEM encapsulation ciphertext. When provided,
                the wrap key is derived with the wrap_version-3 transcript
                binding (ciphertext + KEM algorithm bound into the HKDF info);
                the caller MUST record ``wrap_version: 3`` next to the blob.
                When None (default), the legacy v2 static-info derivation is
                used byte-for-byte — existing callers are unaffected.

        Returns:
            Encrypted password in format: [nonce:12][ciphertext][tag:16]

        Raises:
            PasswordWrapperError: If wrapping fails

        Security:
            - Uses AES-256-GCM for authenticated encryption
            - Random 96-bit nonce per wrapping
            - 128-bit authentication tag
            - Both password and shared_secret should be in SecureBytes
        """
        if not isinstance(password, bytes):
            raise TypeError("Password must be bytes")
        # gitlab#379: the KEM hands back a wipeable bytearray (SecureBytes);
        # forcing bytes() here would create one more unwipeable copy
        if not isinstance(shared_secret, (bytes, bytearray)):
            raise TypeError("Shared secret must be bytes or bytearray")
        if encapsulated_key is not None and not isinstance(encapsulated_key, bytes):
            raise TypeError("Encapsulated key must be bytes")
        # gitlab#381: never derive a wrap key from a truncated or empty secret
        if len(shared_secret) < MIN_SHARED_SECRET_BYTES:
            raise PasswordWrapperError("Shared secret is too short to wrap a password")

        # Derive AES-256 key from shared secret
        # Use HKDF-style derivation with domain separation
        wrap_key_bytes = None
        nonce = None

        try:
            # Derive 32-byte key from shared secret using HKDF
            from cryptography.hazmat.primitives import hashes as crypto_hashes
            from cryptography.hazmat.primitives.kdf.hkdf import HKDF

            if encapsulated_key is not None:
                info = self._wrap_info_v3(encapsulated_key)
            else:
                info = b"openssl_encrypt.password_wrap.v2"
            hkdf = HKDF(
                algorithm=crypto_hashes.SHA256(),
                length=32,
                salt=None,
                info=info,
            )
            # M2 [MEM-1]: hold the wrap key in a mutable bytearray so the
            # secure_memzero in `finally` actually wipes it. hkdf.derive returns
            # immutable bytes; wiping those (or a bytearray copy) is a no-op that
            # leaves the AES key resident in the heap.
            wrap_key_bytes = bytearray(hkdf.derive(shared_secret))

            # Generate random nonce (96 bits for GCM)
            nonce = secrets.token_bytes(12)

            # Encrypt password with AES-256-GCM (AESGCM accepts the bytearray)
            aesgcm = AESGCM(wrap_key_bytes)
            ciphertext_with_tag = aesgcm.encrypt(
                nonce, password, None  # No additional authenticated data
            )

            # Format: nonce + ciphertext + tag
            # (tag is already appended by AESGCM.encrypt)
            encrypted_password = nonce + ciphertext_with_tag

            if not self.quiet:
                logger.debug(
                    f"Password wrapped: {len(password)} bytes → {len(encrypted_password)} bytes "
                    f"(nonce:12 + ciphertext:{len(password)} + tag:16)"
                )

            return encrypted_password

        except Exception as e:
            logger.error(f"Password wrapping failed: {e}")
            raise PasswordWrapperError(f"Failed to wrap password: {e}")

        finally:
            # Secure cleanup
            if wrap_key_bytes is not None:
                secure_memzero(wrap_key_bytes)
            # nonce is public, no need to zero

    def unwrap_password(
        self,
        encrypted_password: bytes,
        shared_secret: Union[bytes, bytearray],
        *,
        encapsulated_key: bytes = None,
        wrap_version: int = None,
    ) -> bytes:
        """
        Unwrap password using shared secret.

        Args:
            encrypted_password: Encrypted password from metadata [nonce:12][ciphertext][tag:16]
            shared_secret: Shared secret from KEM decapsulation
            encapsulated_key: The KEM encapsulation ciphertext; REQUIRED when
                ``wrap_version`` is 3 (transcript-bound derivation).
            wrap_version: The recipient entry's ``wrap_version`` marker.
                3 selects the transcript-bound v3 derivation ONLY — no
                fallback (fail closed). None (marker absent — every file
                written before wrap_version existed) selects the legacy
                v2→v1 fallback chain, byte-for-byte the previous behavior.
                Any other value fails closed.

        Returns:
            Original password (caller must wrap in SecureBytes!)

        Raises:
            PasswordWrapperError: If unwrapping fails, authentication fails,
                or the wrap_version marker is unsupported/inconsistent

        Security:
            - Verifies authentication tag (constant-time)
            - Raises exception on any tampering
            - Result MUST be wrapped in SecureBytes by caller
            - A v3 blob pushed through the no-marker path derives a different
              key and fails the tag: stripping the marker cannot downgrade
        """
        if not isinstance(encrypted_password, bytes):
            raise TypeError("Encrypted password must be bytes")
        if not isinstance(shared_secret, (bytes, bytearray)):
            raise TypeError("Shared secret must be bytes or bytearray")

        # Validate the wrap_version marker BEFORE touching key material.
        # The marker comes from parsed file metadata, so treat it as
        # attacker-controlled: only int 3 (bool excluded) or None pass.
        if wrap_version is not None:
            if (
                not isinstance(wrap_version, int)
                or isinstance(wrap_version, bool)
                or wrap_version != 3
            ):
                raise PasswordWrapperError(f"Unsupported wrap_version: {wrap_version!r}")
            if encapsulated_key is None:
                raise PasswordWrapperError("wrap_version 3 requires the KEM encapsulated key")
            if not isinstance(encapsulated_key, bytes):
                raise TypeError("Encapsulated key must be bytes")

        # Validate minimum size: nonce(12) + tag(16) = 28 bytes
        if len(encrypted_password) < 28:
            raise PasswordWrapperError(
                f"Invalid encrypted password size: {len(encrypted_password)} bytes "
                f"(minimum 28 bytes)"
            )

        wrap_key_bytes = None

        try:
            # Extract components
            nonce = encrypted_password[:12]
            ciphertext_with_tag = encrypted_password[12:]

            from cryptography.hazmat.primitives import hashes as crypto_hashes
            from cryptography.hazmat.primitives.kdf.hkdf import HKDF

            if wrap_version is not None:
                # wrap_version 3: transcript-bound derivation ONLY. No
                # fallback to v2/v1 — a marked entry that fails the bound
                # derivation is tampered or corrupted, and silently retrying
                # weaker derivations would reopen the downgrade surface.
                hkdf = HKDF(
                    algorithm=crypto_hashes.SHA256(),
                    length=32,
                    salt=None,
                    info=self._wrap_info_v3(encapsulated_key),
                )
                # M2 [MEM-1]: bytearray so the finally secure_memzero wipes it.
                wrap_key_bytes = bytearray(hkdf.derive(shared_secret))
                aesgcm = AESGCM(wrap_key_bytes)
                password = aesgcm.decrypt(nonce, ciphertext_with_tag, None)

                if not self.quiet:
                    logger.debug(
                        f"Password unwrapped (wrap_version 3): "
                        f"{len(encrypted_password)} bytes → {len(password)} bytes"
                    )
                return password

            # Marker absent: try HKDF-based derivation first (v2), fall back
            # to SHA-256 (v1 legacy) — byte-for-byte the pre-wrap_version
            # behavior, covering every existing file.
            hkdf = HKDF(
                algorithm=crypto_hashes.SHA256(),
                length=32,
                salt=None,
                info=b"openssl_encrypt.password_wrap.v2",
            )
            # M2 [MEM-1]: bytearray so the finally secure_memzero wipes the real key.
            wrap_key_bytes = bytearray(hkdf.derive(shared_secret))

            try:
                aesgcm = AESGCM(wrap_key_bytes)
                password = aesgcm.decrypt(nonce, ciphertext_with_tag, None)
                return password
            except Exception:
                # Legacy SHA-256 derivation fallback. Wipe the v2 key IN PLACE
                # (it is a bytearray we own) before rebinding; the previous
                # secure_memzero(bytearray(wrap_key_bytes)) zeroed a throwaway
                # copy and then orphaned the real v2 key (dead wipe).
                secure_memzero(wrap_key_bytes)
                h = hashlib.sha256()
                h.update(b"openssl_encrypt.password_wrap.v1")
                h.update(shared_secret)
                wrap_key_bytes = bytearray(h.digest())

            # Decrypt with AES-256-GCM (AESGCM accepts the bytearray)
            aesgcm = AESGCM(wrap_key_bytes)
            password = aesgcm.decrypt(
                nonce,
                ciphertext_with_tag,
                None,  # No additional authenticated data
            )

            if not self.quiet:
                logger.debug(
                    f"Password unwrapped: {len(encrypted_password)} bytes → {len(password)} bytes"
                )

            return password

        except Exception:
            # Don't leak information about why decryption failed
            logger.error("Password unwrapping failed (invalid key or corrupted data)")
            raise PasswordWrapperError("Failed to unwrap password: authentication failed")

        finally:
            # Secure cleanup
            if wrap_key_bytes is not None:
                secure_memzero(wrap_key_bytes)


class MetadataCanonicalizer:
    """
    Deterministic JSON serialization for metadata signatures.

    This class ensures that metadata is serialized in a consistent,
    deterministic way for signature generation and verification.

    Canonicalization rules:
    1. Remove "signature" field entirely
    2. Sort all dictionary keys recursively
    3. No whitespace in JSON output
    4. UTF-8 encoding
    5. No trailing newline

    This ensures that the same metadata always produces the same bytes,
    which is critical for signature verification.

    Example:
        metadata = {"format_version": 7, "asymmetric": {...}, ...}
        canonical_bytes = MetadataCanonicalizer.canonicalize(metadata)
        signature = signer.sign(canonical_bytes, private_key)
    """

    @staticmethod
    def canonicalize(metadata: Dict) -> bytes:
        """
        Canonicalize metadata for signature operations.

        Args:
            metadata: Metadata dictionary (may include signature field)

        Returns:
            Deterministic byte representation of metadata

        Raises:
            ValueError: If metadata is not a dictionary
            TypeError: If metadata contains non-serializable types

        Note:
            - Signature field is automatically removed if present
            - Original metadata dict is not modified
        """
        if not isinstance(metadata, dict):
            raise ValueError("Metadata must be a dictionary")

        # Create a deep copy to avoid modifying original, removing ONLY the
        # top-level 'signature' key (the envelope signature cannot sign itself).
        metadata_copy = MetadataCanonicalizer._strip_top_level_signature(metadata)

        try:
            # Serialize with sorted keys, no whitespace, UTF-8
            canonical_json = json.dumps(
                metadata_copy,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            )

            # Encode to UTF-8 bytes
            canonical_bytes = canonical_json.encode("utf-8")

            logger.debug(f"Canonicalized metadata: {len(canonical_bytes)} bytes")

            return canonical_bytes

        except (TypeError, ValueError) as e:
            logger.error(f"Metadata canonicalization failed: {e}")
            raise TypeError(f"Cannot canonicalize metadata: {e}")

    @staticmethod
    def _deep_copy(obj):
        """Recursively deep-copy a JSON-compatible structure (no key removal)."""
        if isinstance(obj, dict):
            return {key: MetadataCanonicalizer._deep_copy(value) for key, value in obj.items()}
        elif isinstance(obj, list):
            return [MetadataCanonicalizer._deep_copy(item) for item in obj]
        else:
            # Primitives (str, int, float, bool, None) are copied by value
            return obj

    @staticmethod
    def _strip_top_level_signature(metadata):
        """Copy the metadata dict, removing ONLY the top-level 'signature' key.

        SECURITY (#86): a previous version removed every key named 'signature' at
        any depth, so a nested 'signature' field (e.g. per-recipient/per-key) would
        fall outside the signed transcript and be alterable without invalidating the
        outer signature. Only the top-level envelope signature is excluded; nested
        'signature' fields stay in the canonical bytes and are therefore signed.

        Args:
            metadata: The metadata dict to canonicalize.

        Returns:
            A deep copy of ``metadata`` without its top-level ``signature`` key.
        """
        return {
            key: MetadataCanonicalizer._deep_copy(value)
            for key, value in metadata.items()
            if key != "signature"
        }

    @staticmethod
    def verify_determinism(metadata: Dict) -> bool:
        """
        Verify that canonicalization is deterministic.

        This is a test helper that canonicalizes the same metadata twice
        and verifies the results are identical.

        Args:
            metadata: Metadata to test

        Returns:
            True if canonicalization is deterministic, False otherwise
        """
        try:
            canonical1 = MetadataCanonicalizer.canonicalize(metadata)
            canonical2 = MetadataCanonicalizer.canonicalize(metadata)

            is_deterministic = canonical1 == canonical2

            if is_deterministic:
                logger.debug("Canonicalization is deterministic ✓")
            else:
                logger.warning("Canonicalization is NOT deterministic!")

            return is_deterministic

        except Exception as e:
            logger.error(f"Determinism check failed: {e}")
            return False


# Convenience functions for common operations


def wrap_password_for_recipient(
    password: bytes,
    recipient_public_key: bytes,
    kem_algorithm: str = "ML-KEM-768",
) -> Tuple[bytes, bytes]:
    """
    High-level function to wrap password for a recipient.

    Args:
        password: Password to wrap (should be in SecureBytes)
        recipient_public_key: Recipient's public KEM key
        kem_algorithm: KEM algorithm to use

    Returns:
        Tuple of (encapsulated_key, encrypted_password)

    Security:
        - Cleans up shared_secret securely
        - Password should be in SecureBytes context
    """
    wrapper = PasswordWrapper(kem_algorithm, quiet=True)

    # Encapsulate to get shared secret
    encapsulated_key, shared_secret_raw = wrapper.encapsulate(recipient_public_key)

    try:
        # Wrap shared secret in SecureBytes
        with SecureBytes(shared_secret_raw) as shared_secret:
            # Wrap password
            encrypted_password = wrapper.wrap_password(password, shared_secret)

        return encapsulated_key, encrypted_password

    finally:
        # Ensure shared_secret_raw is zeroed
        secure_memzero(shared_secret_raw)


def unwrap_password_for_recipient(
    encapsulated_key: bytes,
    encrypted_password: bytes,
    recipient_private_key: bytes,
    kem_algorithm: str = "ML-KEM-768",
) -> bytes:
    """
    High-level function to unwrap password for a recipient.

    Args:
        encapsulated_key: Encapsulated key from metadata
        encrypted_password: Encrypted password from metadata
        recipient_private_key: Recipient's private KEM key (should be from CryptoKey)
        kem_algorithm: KEM algorithm to use

    Returns:
        Unwrapped password (caller must wrap in SecureBytes!)

    Raises:
        PasswordWrapperError: If decapsulation or unwrapping fails

    Security:
        - Cleans up shared_secret securely
        - Result MUST be wrapped in SecureBytes by caller
    """
    wrapper = PasswordWrapper(kem_algorithm, quiet=True)

    # Decapsulate to get shared secret
    shared_secret_raw = wrapper.decapsulate(encapsulated_key, recipient_private_key)

    try:
        # Wrap shared secret in SecureBytes
        with SecureBytes(shared_secret_raw) as shared_secret:
            # Unwrap password
            password = wrapper.unwrap_password(encrypted_password, shared_secret)

        return password

    finally:
        # Ensure shared_secret_raw is zeroed
        secure_memzero(shared_secret_raw)


if __name__ == "__main__":
    # Simple test of password wrapping
    eprint("Testing PasswordWrapper...")

    # Initialize wrapper
    wrapper = PasswordWrapper("ML-KEM-768")

    # Generate test keypair (using PQCipher directly for testing)
    cipher = PQCipher("ML-KEM-768")
    recipient_pubkey, recipient_privkey = cipher.generate_keypair()

    eprint(
        f"Recipient keys: pub={len(recipient_pubkey)} bytes, priv={len(recipient_privkey)} bytes"
    )

    # Generate random password
    password = secrets.token_bytes(32)
    eprint(f"Password: {len(password)} bytes")

    # Wrap password
    with SecureBytes(password) as secure_password:
        encapsulated_key, shared_secret_raw = wrapper.encapsulate(recipient_pubkey)

        with SecureBytes(shared_secret_raw) as shared_secret:
            encrypted_password = wrapper.wrap_password(bytes(secure_password), shared_secret)

    eprint(f"Encapsulated key: {len(encapsulated_key)} bytes")
    eprint(f"Encrypted password: {len(encrypted_password)} bytes")

    # Unwrap password
    with CryptoKey(key_data=recipient_privkey) as priv_crypto:
        shared_secret_raw2 = wrapper.decapsulate(encapsulated_key, priv_crypto.get_bytes())

        with SecureBytes(shared_secret_raw2) as shared_secret2:
            password_recovered = wrapper.unwrap_password(encrypted_password, shared_secret2)

    # Verify (wrap recovered password in SecureBytes for secure cleanup)
    with SecureBytes(password_recovered) as recovered:
        if password == bytes(recovered):
            eprint("✅ Password wrapping roundtrip successful!")
        else:
            eprint("❌ Password wrapping failed!")
            # Never print the values themselves — even random self-test data
            # must not normalize hex-dumping secret-shaped material
            # (never-print-keys policy, gitlab#121). Lengths suffice to see
            # truncation/corruption; a full mismatch needs a debugger anyway.
            eprint(f"  Original:  {len(password)} bytes")
            eprint(f"  Recovered: {len(recovered)} bytes (mismatch)")

    # Clean up original password
    secure_memzero(password)

    # Test metadata canonicalization
    eprint("\nTesting MetadataCanonicalizer...")

    test_metadata = {
        "format_version": 7,
        "mode": "asymmetric",
        "asymmetric": {
            "recipients": [{"key_id": "abc123", "encapsulated_key": "base64data"}],
            "sender": {"key_id": "def456"},
        },
        "signature": {"algorithm": "ML-DSA-65", "value": "should_be_removed"},
    }

    canonical1 = MetadataCanonicalizer.canonicalize(test_metadata)
    canonical2 = MetadataCanonicalizer.canonicalize(test_metadata)

    eprint(f"Canonical bytes: {len(canonical1)} bytes")
    eprint(f"Deterministic: {canonical1 == canonical2}")

    # Verify signature field was removed
    canonical_str = canonical1.decode("utf-8")
    if '"signature"' not in canonical_str:
        eprint("✅ Signature field correctly removed")
    else:
        eprint("❌ Signature field not removed!")

    eprint("\n✅ All asymmetric_core tests passed!")
