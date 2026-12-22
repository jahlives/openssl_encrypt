#!/usr/bin/env python3
"""
Utility functions for PQC keystore operations
"""

import base64
import contextlib
import getpass
import json
import logging
import os
from typing import Any, Dict, Optional, Tuple

from .crypt_errors import KeystoreError, ValidationError
from .crypt_utils import eprint, prompt_password, sanitize_for_display

# Set up module-level logger
logger = logging.getLogger(__name__)

# gitlab#382: how many dual-encrypted keystore entries an encrypt run tries
# with the file password before it stops looking. Each attempt is one
# keystore-level key derivation, and every new file password adds an entry.
MAX_DUAL_KEY_CANDIDATES = 8

MISSING_KEYFILE_KDF_MESSAGE = (
    "Cannot unwrap the private key in the PQC keyfile: the Python package it "
    "needs (argon2-cffi) is not installed"
)


class KeystoreRefusal(KeystoreError):
    """A keystore operation was refused for a reason the user should read.

    ``reason`` is always static text written in this code base, never text
    taken from another exception, a file or the command line, so it can be
    printed as it is (gitlab#382). Any other ``KeystoreError`` is reported
    with a generic message. The one exception are the path and "would not
    load again" refusals of the keystore module (:func:`_refusal_with_own_text`):
    their text is fixed wording around an escaped path or key-type name.
    """

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _refusal_with_own_text(error: BaseException) -> Optional["KeystoreRefusal"]:
    """Turn a keystore refusal that explains itself into a :class:`KeystoreRefusal`.

    ``KeystorePathError`` (a link somebody else controls, not a regular
    file) and ``KeystoreUnloadableError`` (the keystore would not load again)
    say what the user has to change. Reporting them as "wrong keystore
    password?" or "could not be opened or updated" hides that (gitlab#405).

    Args:
        error: What a keystore operation raised.

    Returns:
        The refusal carrying the error's own text, or ``None`` for any other
        error (the caller keeps its generic message).
    """
    from .keystore_cli import KeystorePathError, KeystoreUnloadableError

    if isinstance(error, (KeystorePathError, KeystoreUnloadableError)):
        return KeystoreRefusal(str(error))
    return None


def _coerce_format_version(container: Optional[Dict[str, Any]], default: int) -> int:
    """Read ``format_version`` from parsed metadata, type-safely.

    The keystore paths consume raw ``json.loads`` output; crafted metadata
    can carry any JSON type in ``format_version``, and a non-int reaching a
    ``>=`` version gate raises an unhandled TypeError (review LOW-2,
    gitlab#111). Legitimately written files always store an int.

    Args:
        container: Parsed metadata (or header-config) dict, or None.
        default: Version to assume when the field is absent (or the
            container is None) — mirrors the previous ``.get`` defaults.

    Returns:
        The format version as an int.

    Raises:
        ValidationError: If the field is present but not an int
            (bool is rejected explicitly: ``True >= 4`` is valid Python
            but nonsense metadata). Fail closed, clean error.
    """
    fv = default if container is None else container.get("format_version", default)
    if not isinstance(fv, int) or isinstance(fv, bool):
        raise ValidationError(f"Invalid format_version type: {type(fv).__name__}")
    return fv


def extract_key_id_from_metadata(encrypted_file: str, verbose: bool = False) -> Optional[str]:
    """
    Extract PQC keystore key ID from encrypted file metadata

    Args:
        encrypted_file: Path to the encrypted file
        verbose: Whether to print verbose output

    Returns:
        Optional[str]: The key ID if found, None otherwise
    """
    try:
        with open(encrypted_file, "rb") as f:
            data = f.read(8192)  # Read enough for the header - increased to 8KB for large PQC keys

        # Find the colon separator
        colon_pos = data.find(b":")
        if colon_pos > 0:
            metadata_b64 = data[:colon_pos]
            try:
                metadata_json = base64.b64decode(metadata_b64).decode("utf-8")

                # First try direct JSON parsing
                try:
                    metadata = json.loads(metadata_json)
                    format_version = metadata.get("format_version", 1)

                    # Handle format_version 6 and later (gitlab#325: every
                    # later format records the id in the same place; they used
                    # to fall through to the first-UUID regex below)
                    if isinstance(format_version, int) and format_version >= 6:
                        # derivation_config.keystore_id
                        if (
                            "derivation_config" in metadata
                            and "keystore_id" in metadata["derivation_config"]
                        ):
                            key_id = metadata["derivation_config"]["keystore_id"]
                            if not isinstance(key_id, str):
                                # untrusted metadata: a key id is a string or nothing
                                return None
                            if verbose:
                                logger.info(
                                    f"Found key ID in format version 6+ metadata derivation_config: {sanitize_for_display(str(key_id))[:120]}"
                                )
                            return key_id
                        # Also check old location for backward compatibility (dual encryption migration)
                        elif (
                            "derivation_config" in metadata
                            and "kdf_config" in metadata["derivation_config"]
                            and "dual_encryption" in metadata["derivation_config"]["kdf_config"]
                            and metadata["derivation_config"]["kdf_config"]["dual_encryption"]
                        ):
                            if verbose:
                                logger.info(
                                    "Found dual_encryption flag in format version 6 metadata"
                                )
                    # Handle format_version 5
                    elif format_version == 5:
                        # Format version 5 follows the same structure as v4, look in derivation_config.kdf_config
                        if (
                            "derivation_config" in metadata
                            and "kdf_config" in metadata["derivation_config"]
                            and "pqc_keystore_key_id" in metadata["derivation_config"]["kdf_config"]
                        ):
                            key_id = metadata["derivation_config"]["kdf_config"][
                                "pqc_keystore_key_id"
                            ]
                            if verbose:
                                logger.info(
                                    f"Found key ID in format version 5 metadata derivation_config: {sanitize_for_display(str(key_id))[:120]}"
                                )
                            return key_id
                        # Also check for dual_encryption flag in kdf_config
                        elif (
                            "derivation_config" in metadata
                            and "kdf_config" in metadata["derivation_config"]
                            and "dual_encryption" in metadata["derivation_config"]["kdf_config"]
                            and metadata["derivation_config"]["kdf_config"]["dual_encryption"]
                        ):
                            if verbose:
                                logger.info(
                                    "Found dual_encryption flag in format version 5 metadata"
                                )
                        # Check in the root level hash_config for backward compatibility
                        elif (
                            "hash_config" in metadata
                            and "pqc_keystore_key_id" in metadata["hash_config"]
                        ):
                            key_id = metadata["hash_config"]["pqc_keystore_key_id"]
                            if verbose:
                                logger.info(
                                    f"Found key ID in format version 5 legacy location: {sanitize_for_display(str(key_id))[:120]}"
                                )
                            return key_id
                    # Handle format_version 4
                    elif format_version == 4:
                        # First check in derivation_config.kdf_config
                        if (
                            "derivation_config" in metadata
                            and "kdf_config" in metadata["derivation_config"]
                            and "pqc_keystore_key_id" in metadata["derivation_config"]["kdf_config"]
                        ):
                            key_id = metadata["derivation_config"]["kdf_config"][
                                "pqc_keystore_key_id"
                            ]
                            if verbose:
                                logger.info(
                                    f"Found key ID in format version 4 metadata derivation_config: {sanitize_for_display(str(key_id))[:120]}"
                                )
                            return key_id
                        # Also check for dual_encryption flag in kdf_config
                        elif (
                            "derivation_config" in metadata
                            and "kdf_config" in metadata["derivation_config"]
                            and "dual_encryption" in metadata["derivation_config"]["kdf_config"]
                            and metadata["derivation_config"]["kdf_config"]["dual_encryption"]
                        ):
                            if verbose:
                                logger.info(
                                    "Found dual_encryption flag in format version 4 metadata"
                                )
                        # Check in the root level hash_config for backward compatibility
                        elif (
                            "hash_config" in metadata
                            and "pqc_keystore_key_id" in metadata["hash_config"]
                        ):
                            key_id = metadata["hash_config"]["pqc_keystore_key_id"]
                            if verbose:
                                logger.info(
                                    f"Found key ID in format version 4 legacy location: {sanitize_for_display(str(key_id))[:120]}"
                                )
                            return key_id
                    # Handle format_version 1-3
                    elif (
                        "hash_config" in metadata
                        and "pqc_keystore_key_id" in metadata["hash_config"]
                    ):
                        key_id = metadata["hash_config"]["pqc_keystore_key_id"]
                        if verbose:
                            logger.info(
                                f"Found key ID in metadata JSON: {sanitize_for_display(str(key_id))[:120]}"
                            )
                        return key_id
                except json.JSONDecodeError:
                    if verbose:
                        logger.info("JSON parsing failed, trying regex")

                # Fall back to regex for UUID pattern
                import re

                uuid_pattern = r"([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})"
                matches = re.findall(uuid_pattern, metadata_json)

                if matches:
                    # In case of multiple matches, prefer one that's after "pqc_keystore_key_id"
                    for i in range(len(metadata_json) - 20):
                        if metadata_json[i : i + 20].find("pqc_keystore_key_id") >= 0:
                            # Found the key, now see which UUID is closest after this position
                            for match in matches:
                                if metadata_json[i:].find(match) >= 0:
                                    if verbose:
                                        logger.info(f"Found key ID using regex: {match}")
                                    return match

                    # If we couldn't find one after the key name, just return the first match
                    if verbose:
                        logger.info(f"Found potential key ID: {matches[0]}")
                    return matches[0]
            except Exception as e:
                if verbose:
                    logger.info(f"Error decoding metadata: {e}")

        # Fall back to legacy OSENC format
        header_start = data.find(b"OSENC")
        if header_start >= 0:
            header_end = data.find(b"HEND")
            if header_end > header_start:
                header_json = data[header_start + 5 : header_end].decode("utf-8")
                try:
                    header_config = json.loads(header_json)

                    # Extract key ID from hash_config
                    if "hash_config" in header_config:
                        key_id = header_config["hash_config"].get("pqc_keystore_key_id")
                        if key_id and verbose:
                            eprint(
                                f"Found key ID in metadata: {sanitize_for_display(str(key_id))[:120]}"
                            )
                        return key_id
                except Exception as e:
                    if verbose:
                        logger.info(f"Error parsing legacy header JSON: {e}")
    except Exception as e:
        if verbose:
            logger.info(f"Error extracting key ID from metadata: {e}")

    # Check for embedded private key
    try:
        with open(encrypted_file, "rb") as f:
            header_data = f.read(
                8192
            )  # Read enough for header with embedded key - increased to 8KB for large PQC keys

        # Try to detect if there's an embedded private key
        try:
            parts = header_data.split(b":", 1)
            if len(parts) > 1:
                metadata_b64 = parts[0]
                metadata_json = base64.b64decode(metadata_b64).decode("utf-8")

                try:
                    header_config = json.loads(metadata_json)
                    format_version = header_config.get("format_version", 1)

                    # Handle format_version 4
                    if format_version == 4:
                        # Check if there's a PQC public key in the metadata
                        if (
                            "encryption" in header_config
                            and "pqc_public_key" in header_config["encryption"]
                        ):
                            # This file has an embedded public key, which means it might have an embedded private key
                            if verbose:
                                logger.info("Found embedded PQC public key in format v4 metadata")

                            # Check for embedded private key
                            if "pqc_private_key" in header_config["encryption"]:
                                # Check for embedded private key marker
                                private_key_marker = header_config["encryption"].get(
                                    "pqc_private_key_embedded"
                                )
                                if private_key_marker:
                                    if verbose:
                                        logger.info("File has embedded private key")
                                    return "EMBEDDED_PRIVATE_KEY"
                    # Handle format_version 1-3
                    elif (
                        "hash_config" in header_config
                        and "pqc_public_key" in header_config["hash_config"]
                    ):
                        # This file has an embedded public key, which means it might have an embedded private key
                        if verbose:
                            logger.info("Found embedded PQC public key in metadata")

                        # Check for embedded private key marker
                        private_key_marker = header_config["hash_config"].get(
                            "pqc_private_key_embedded"
                        )
                        if private_key_marker:
                            if verbose:
                                logger.info("File has embedded private key")
                            return "EMBEDDED_PRIVATE_KEY"
                except json.JSONDecodeError:
                    # If we can't parse as JSON but there's a match for private key
                    if metadata_json.find("pqc_private_key_embedded") >= 0:
                        if verbose:
                            logger.info("Found embedded private key indicator")
                        return "EMBEDDED_PRIVATE_KEY"
        except Exception as e:
            if verbose:
                logger.info(f"Error checking for embedded private key: {e}")

    except Exception as e:
        if verbose:
            logger.info(f"Error checking for embedded key: {e}")

    return None


def get_keystore_password(args) -> str:
    """
    Get keystore password from command-line arguments or prompt

    Args:
        args: Command-line arguments

    Returns:
        str: Keystore password
    """
    # Check if a password is provided in the arguments
    if hasattr(args, "keystore_password") and args.keystore_password:
        return args.keystore_password

    # Check if a password file is provided
    if hasattr(args, "keystore_password_file") and args.keystore_password_file:
        try:
            # Warn if the password file is readable/writable by group or others
            # (#101). A warning, not a refusal, to match the tool's other advisory
            # checks; restrict with chmod 600.
            try:
                if os.stat(args.keystore_password_file).st_mode & 0o077:
                    if not getattr(args, "quiet", False):
                        eprint(
                            f"Warning: keystore password file "
                            f"'{sanitize_for_display(str(args.keystore_password_file))}' "
                            f"is accessible to group/others; "
                            f"restrict it (chmod 600)."
                        )
            except OSError:
                pass
        except Exception:  # the advisory check above must never decide the outcome
            pass
        # This line keeps what 1.4.9 did with a file that cannot be read: a
        # warning (unless --quiet) and the prompt below, so a decryption that
        # worked there keeps working. The warning never quotes file bytes.
        from .crypt_utils import PasswordFileUnreadable, keystore_password_file_text

        try:
            return keystore_password_file_text(args.keystore_password_file)
        except PasswordFileUnreadable as error:
            if not getattr(args, "quiet", False):
                eprint(f"Warning: {error}")

    # For decryption operations, we should always prompt for a separate keystore password
    # rather than reusing the file password, as they could be different

    # Prompt user for password (always prompt for keystore operations to ensure we get the right password)
    return prompt_password("Enter keystore password: ")


def get_pqc_key_for_decryption(args, hash_config=None, metadata=None):
    """
    Get PQC key for decryption, checking keystore if available

    Args:
        args: Command-line arguments
        hash_config: Hash configuration with possible key ID
        metadata: Full metadata if available (for format version 4 support)

    Returns:
        tuple: (pqc_keypair, pqc_private_key, key_id)
    """
    # Initialize variables
    pqc_keypair = None
    pqc_private_key = None
    key_id = None
    format_version = 3  # Default to format version 3

    # Determine format version if metadata is provided
    if metadata:
        format_version = _coerce_format_version(metadata, 3)

    # Check if we have a key ID in the hash_config or metadata
    if (
        format_version >= 6
        and metadata
        and isinstance(metadata.get("derivation_config"), dict)
        and "keystore_id" in metadata["derivation_config"]
    ):
        # v6 and every later format record the id as derivation_config.keystore_id.
        # gitlab#325: this used to be read for v6 only, leaving current files to
        # the first-UUID-in-the-header regex fallback below.
        key_id = metadata["derivation_config"]["keystore_id"]
        if not getattr(args, "quiet", False):
            eprint(
                f"Found key ID in metadata derivation_config (v{format_version}): {sanitize_for_display(str(key_id))[:120]}"
            )
    elif format_version >= 4 and metadata:
        # Check for key ID in the v4+ structure (all use the same kdf_config
        # layout; v6 is handled by the dedicated branch above)
        if (
            "derivation_config" in metadata
            and "kdf_config" in metadata["derivation_config"]
            and "pqc_keystore_key_id" in metadata["derivation_config"]["kdf_config"]
        ):
            key_id = metadata["derivation_config"]["kdf_config"]["pqc_keystore_key_id"]
            if not getattr(args, "quiet", False):
                version_label = f"v{format_version}"
                eprint(
                    f"Found key ID in metadata derivation_config ({version_label}): {sanitize_for_display(str(key_id))[:120]}"
                )
    elif hash_config and "pqc_keystore_key_id" in hash_config:
        # Legacy format (1-3)
        key_id = hash_config["pqc_keystore_key_id"]
        if not getattr(args, "quiet", False):
            eprint(f"Found key ID in hash_config: {sanitize_for_display(str(key_id))[:120]}")

    # If no key ID found yet, try extracting from file
    if not key_id and hasattr(args, "input") and args.input:
        # Use the improved extract_key_id_from_metadata function
        # which now includes regex-based extraction for robustness
        key_id = extract_key_id_from_metadata(args.input, getattr(args, "verbose", False))
        if key_id and not getattr(args, "quiet", False):
            eprint(f"Found key ID in file metadata: {sanitize_for_display(str(key_id))[:120]}")

    # gitlab#357: an embedded private key is NEVER handed back from here. The
    # core decrypt path is the only consumer of encryption.pqc_private_key: it
    # decrypts the key with the file password when pqc_key_encrypted is set and
    # refuses it otherwise (gitlab#229). Returning it as an "explicit" key would
    # skip that gate (the sentinel itself is read from the file's own metadata).
    # untrusted metadata: a key id is a string or nothing
    if key_id is not None and not isinstance(key_id, str):
        if not getattr(args, "quiet", False):
            eprint("Ignoring a non-string key ID in file metadata")
        key_id = None
    if key_id == "EMBEDDED_PRIVATE_KEY":
        return None, None, key_id

    # Check for dual encryption flag in metadata
    dual_encryption = False

    if format_version >= 4 and metadata:
        # Every v4+ format keeps the flag in derivation_config.kdf_config.
        # gitlab#325: this used to stop at v6, so a newer file's flag was
        # ignored here and the keystore's dual-encryption mismatch gate
        # (gitlab#131 F18) was never reached for it.
        derivation_config = metadata.get("derivation_config")
        kdf_config = (
            derivation_config.get("kdf_config") if isinstance(derivation_config, dict) else None
        )
        if isinstance(kdf_config, dict) and "dual_encryption" in kdf_config:
            dual_encryption = bool(kdf_config["dual_encryption"])
            if not getattr(args, "quiet", False) and dual_encryption:
                eprint(f"Dual encryption is enabled for this file (format v{format_version})")
    elif hash_config and "dual_encryption" in hash_config:
        # Legacy format (v1-3)
        dual_encryption = hash_config["dual_encryption"]
        if not getattr(args, "quiet", False) and dual_encryption:
            eprint("Dual encryption is enabled for this file")

    # If we have a keystore and key ID, try to retrieve the key
    if key_id and key_id != "EMBEDDED_PRIVATE_KEY" and hasattr(args, "keystore") and args.keystore:
        try:
            # Get keystore password
            keystore_password = get_keystore_password(args)

            # Import now to avoid circular imports
            from .keystore_cli import get_key_from_keystore

            # Get the file password for dual encryption if needed
            file_password = None
            if dual_encryption and hasattr(args, "password"):
                # For dual encryption, we need both the keystore password and the file password
                # same form the encrypt side used (gitlab#325)
                file_password = _dual_encryption_file_password(args.password)
                if not getattr(args, "quiet", False):
                    eprint("Using file password for dual-encrypted key")

            # Get key from keystore
            public_key, private_key = get_key_from_keystore(
                args.keystore,
                key_id,
                keystore_password,
                None,  # key_password
                getattr(args, "quiet", False),
                file_password,
            )

            pqc_keypair = (public_key, private_key)
            pqc_private_key = private_key

            if not getattr(args, "quiet", False):
                eprint("Successfully retrieved key from keystore using ID from metadata")
                if dual_encryption:
                    eprint("Key was dual-encrypted with both keystore and file passwords")

            return pqc_keypair, pqc_private_key, key_id
        except Exception as e:
            if getattr(args, "verbose", False):
                logger.info(f"Failed to get key from keystore: {e}")

    # Fall back to pqc_keyfile if specified
    if hasattr(args, "pqc_keyfile") and args.pqc_keyfile and os.path.exists(args.pqc_keyfile):
        try:
            # Load key pair from file
            with open(args.pqc_keyfile, "r") as f:
                # MED-8 Security fix: Use secure JSON validation for PQC key file loading
                json_content = f.read()
                try:
                    from .json_validator import (
                        JSONSecurityError,
                        JSONValidationError,
                        secure_json_loads,
                    )

                    key_data = secure_json_loads(json_content)
                except (JSONSecurityError, JSONValidationError) as e:
                    eprint(f"Error: PQC key file validation failed: {sanitize_for_display(str(e))}")
                    return None, None, None
                except ImportError:
                    # Fallback to basic JSON loading if validator not available
                    try:
                        key_data = json.loads(json_content)
                    except json.JSONDecodeError as e:
                        eprint(
                            f"Error: Invalid JSON in PQC key file: {sanitize_for_display(str(e))}"
                        )
                        return None, None, None

            if "public_key" in key_data and "private_key" in key_data:
                # Check if the private key is encrypted
                # gitlab#363: a keyfile marked encrypted but lacking its salt
                # is a failed unwrap, not an unencrypted key (it used to hand
                # the ciphertext back as the private key).
                if key_data.get("key_encrypted", False):
                    # Get password for decryption
                    keyfile_password = prompt_password(
                        "Enter password to decrypt the private key in keyfile: "
                    ).encode()

                    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

                    from .pqc_keyfile import derive_pqc_keyfile_key

                    try:
                        # gitlab#363: the keyfile's own "key_kdf" descriptor
                        # decides the derivation (Argon2id; a keyfile without a
                        # descriptor predates gitlab#131 and uses the legacy
                        # KDF). This used to hard-code the legacy derivation, so
                        # a current keyfile never unwrapped here. A malformed or
                        # out-of-range descriptor raises before any KDF runs and
                        # ends in the same "no key" result as a wrong password.
                        key_salt = base64.b64decode(key_data["key_salt"])
                        encryption_key = derive_pqc_keyfile_key(
                            keyfile_password, key_salt, key_data.get("key_kdf")
                        )
                        encrypted_private_key = base64.b64decode(key_data["private_key"])

                        # Format: nonce (12 bytes) + encrypted_key
                        nonce = encrypted_private_key[:12]
                        encrypted_key_data = encrypted_private_key[12:]

                        # Decrypt the private key with the password-derived key
                        cipher = AESGCM(encryption_key)
                        private_key = cipher.decrypt(nonce, encrypted_key_data, None)

                        # Decode public key
                        public_key = base64.b64decode(key_data["public_key"])

                        pqc_keypair = (public_key, private_key)
                        pqc_private_key = private_key

                        if not getattr(args, "quiet", False):
                            eprint(
                                f"Successfully decrypted and loaded key from PQC keyfile: {sanitize_for_display(str(args.pqc_keyfile))}"
                            )

                        return pqc_keypair, pqc_private_key, None
                    except ImportError:
                        # gitlab#385: a missing KDF package is not a wrong
                        # password; shown even with --quiet, like other errors
                        eprint(MISSING_KEYFILE_KDF_MESSAGE)
                    except Exception as e:
                        if not getattr(args, "quiet", False):
                            eprint(
                                "Could not unwrap the private key in the PQC keyfile "
                                "(wrong password, or a damaged or unsupported keyfile)"
                            )
                        if getattr(args, "verbose", False):
                            logger.info(f"Failed to decrypt key from file: {type(e).__name__}")
                else:
                    # Unencrypted private key
                    public_key = base64.b64decode(key_data["public_key"])
                    private_key = base64.b64decode(key_data["private_key"])

                    pqc_keypair = (public_key, private_key)
                    pqc_private_key = private_key

                    if not getattr(args, "quiet", False):
                        # gitlab#385: same warning as the command-line reader
                        eprint("WARNING: Using legacy unencrypted private key from keyfile")
                        eprint(
                            f"Using key from PQC keyfile: {sanitize_for_display(str(args.pqc_keyfile))}"
                        )

                    return pqc_keypair, pqc_private_key, None
        except Exception as e:
            if getattr(args, "verbose", False):
                logger.info(f"Failed to load key from file: {e}")

    return None, None, None


def _new_keystore_password_accepted(
    keystore_password, force_password: bool, quiet: bool, args=None
) -> bool:
    """Whether a keystore may be created under this password (gitlab#351 / gitlab#405).

    Args:
        keystore_password: The password of the keystore that would be created.
        force_password: The caller accepts a password that fails the policy.
        quiet: Suppress the warning of the line that only warns.
        args: Parsed command line whose policy options select the policy.

    Returns:
        False when the keystore must not be created (the reason is printed).
    """
    from .password_policy import check_additional_new_password

    if check_additional_new_password(
        keystore_password, "Keystore password", force=bool(force_password), quiet=quiet, args=args
    ):
        return True
    eprint(
        "The key was not copied to a new keystore: its password does not meet "
        "the password policy. The file itself is not affected."
    )
    return False


def store_pqc_key_in_keystore(
    metadata,
    keystore_path,
    keystore_password,
    key_id=None,
    quiet=False,
    force_password=False,
    args=None,
):
    """
    Extract already-encrypted private key from metadata and store it in the keystore

    Args:
        metadata: The file metadata containing the encrypted key
        keystore_path: Path to the keystore file
        keystore_password: Password for the keystore
        key_id: Optional existing key ID to update (or create new if None)
        quiet: Whether to suppress output
        force_password: Accept a password for a keystore that is CREATED here
            although it does not meet the password policy (gitlab#405). The
            password of an existing keystore is never judged.
        args: The parsed command line of the encrypt run, whose password
            policy options select the policy for that check (the standard
            policy without it).

    Returns:
        str: The key ID used to store the key; None when nothing was stored
    """
    # Check format version to determine where to look for fields
    format_version = metadata.get("format_version", 1)

    # Check for dual encryption flag based on format version
    dual_encrypt_enabled = False
    encrypted_private_key = None
    public_key = None
    algorithm = None

    if format_version == 6 or format_version == 5:
        # Format version 6 and 5 structures (same structure for key storage)
        if "derivation_config" in metadata and "kdf_config" in metadata["derivation_config"]:
            dual_encrypt_enabled = metadata["derivation_config"]["kdf_config"].get(
                "dual_encryption", False
            )

        if "encryption" in metadata:
            # Check for private key in encryption section
            if "pqc_private_key" in metadata["encryption"]:
                encrypted_private_key = base64.b64decode(metadata["encryption"]["pqc_private_key"])

            # Get public key from encryption section
            if "pqc_public_key" in metadata["encryption"]:
                public_key = base64.b64decode(metadata["encryption"]["pqc_public_key"])

            # Get algorithm from encryption section
            algorithm = metadata["encryption"].get("algorithm", "kyber768-hybrid")
    elif format_version == 4:
        # Format version 4 structure
        if "derivation_config" in metadata and "kdf_config" in metadata["derivation_config"]:
            dual_encrypt_enabled = metadata["derivation_config"]["kdf_config"].get(
                "dual_encryption", False
            )

        if "encryption" in metadata:
            # Check for private key in encryption section
            if "pqc_private_key" in metadata["encryption"]:
                encrypted_private_key = base64.b64decode(metadata["encryption"]["pqc_private_key"])

            # Get public key from encryption section
            if "pqc_public_key" in metadata["encryption"]:
                public_key = base64.b64decode(metadata["encryption"]["pqc_public_key"])

            # Get algorithm from encryption section
            algorithm = metadata["encryption"].get("algorithm", "kyber768-hybrid")
    else:
        # Legacy format (1-3)
        dual_encrypt_enabled = metadata.get("pqc_dual_encrypt_key", False) or metadata.get(
            "dual_encryption", False
        )

        if "pqc_private_key" in metadata:
            encrypted_private_key = base64.b64decode(metadata["pqc_private_key"])

        if "pqc_public_key" in metadata:
            public_key = base64.b64decode(metadata["pqc_public_key"])

        algorithm = metadata.get("algorithm", "kyber768-hybrid")

    # Check if we have the necessary data to proceed
    if encrypted_private_key is None or not dual_encrypt_enabled:
        if not quiet:
            eprint(
                f"No PQC private key in metadata or dual encryption not enabled (format v{format_version})"
            )
        return None

    # Import necessary dependencies here to prevent circular imports
    from .keystore_cli import PQCKeystore, keystore_write_lock
    from .secure_memory import secure_memzero

    # gitlab#382: one writer at a time from the load to the last change. The
    # copy made here is a convenience: the encrypted key stays in the file's
    # metadata, so a refusal (keystore busy or changed) loses nothing.
    keystore_lock = contextlib.ExitStack()
    try:
        # gitlab#405: a keystore that is created here gets the same check of
        # its new password as one created by the keystore tool or by an
        # encryption. Checked before the lock, so a refusal leaves no file.
        new_password_accepted = os.path.exists(keystore_path) or _new_keystore_password_accepted(
            keystore_password, force_password, quiet, args
        )
        if not new_password_accepted:
            return None
        keystore_lock.enter_context(keystore_write_lock(keystore_path))
        # Create or load keystore
        keystore = PQCKeystore(keystore_path)
        if not os.path.exists(keystore_path):
            # the file went away since the check above: judge the password now
            if not _new_keystore_password_accepted(keystore_password, force_password, quiet, args):
                return None
            if not quiet:
                eprint(f"Creating new keystore: {keystore_path}")
            keystore.create_keystore(keystore_password)
        else:
            keystore.load_keystore(keystore_password)

        # If algorithm is not found in metadata, use a default
        if algorithm is None:
            algorithm = "kyber768-hybrid"

        # Clean algorithm name if it has -hybrid suffix
        if algorithm.endswith("-hybrid"):
            algorithm = algorithm[:-7]  # Remove -hybrid suffix

        # If we have a key ID and the key exists, update it
        import datetime

        description = f"Updated from file on {datetime.datetime.now().strftime('%Y-%m-%d')}"
        tags = ["from-file", "dual-encrypted", f"format-v{format_version}"]

        if key_id and key_id in [k["key_id"] for k in keystore.list_keys()]:
            # Check if update_key method exists in PQCKeystore
            if hasattr(keystore, "update_key"):
                if not quiet:
                    eprint(
                        f"Updating existing key in keystore: {sanitize_for_display(str(key_id))[:120]}"
                    )
                # Update the key using the update_key method
                keystore.update_key(
                    key_id=key_id,
                    private_key=encrypted_private_key,
                    description=description,
                    tags=tags,
                )
            else:
                # If update_key doesn't exist, try to remove and recreate the key
                if not quiet:
                    eprint(
                        f"Replacing existing key in keystore: {sanitize_for_display(str(key_id))[:120]}"
                    )
                keystore.remove_key(key_id)
                keystore.add_key(
                    algorithm=algorithm,
                    public_key=public_key,
                    private_key=encrypted_private_key,
                    description=description,
                    tags=tags,
                    use_master_password=True,
                )

                # Mark the key as specially encrypted (for recordkeeping)
                # This won't change how it's encrypted, but will indicate it's from a dual-encrypted file
                if hasattr(keystore, "_key_has_dual_encryption_flag"):
                    keystore._key_has_dual_encryption_flag(key_id, True)
        else:
            # Add as a new key
            if not quiet:
                eprint("Adding new key to keystore")
            key_id = keystore.add_key(
                algorithm=algorithm,
                public_key=public_key,
                private_key=encrypted_private_key,
                description=description,
                tags=tags,
                use_master_password=True,
            )

            # Mark the key as specially encrypted (for recordkeeping)
            # This won't change how it's encrypted, but will indicate it's from a dual-encrypted file
            if hasattr(keystore, "_key_has_dual_encryption_flag"):
                keystore._key_has_dual_encryption_flag(key_id, True)

            # Update metadata with the key ID based on format version
            if format_version == 6:
                # For v6, use the new keystore_id location
                if "derivation_config" in metadata:
                    metadata["derivation_config"]["keystore_id"] = key_id
            elif format_version == 5:
                if (
                    "derivation_config" in metadata
                    and "kdf_config" in metadata["derivation_config"]
                ):
                    metadata["derivation_config"]["kdf_config"]["pqc_keystore_key_id"] = key_id
            elif format_version == 4:
                if (
                    "derivation_config" in metadata
                    and "kdf_config" in metadata["derivation_config"]
                ):
                    metadata["derivation_config"]["kdf_config"]["pqc_keystore_key_id"] = key_id
            else:
                # Legacy format update
                metadata["pqc_keystore_key_id"] = key_id

        if not quiet:
            eprint(
                f"Successfully stored PQC key in keystore with ID: {sanitize_for_display(str(key_id))[:120]}"
            )

        return key_id

    except Exception as e:
        if not quiet:
            eprint(f"Error storing PQC key in keystore: {sanitize_for_display(str(e))}")
        return None
    finally:
        keystore_lock.close()
        # Clean up sensitive data. encrypted_private_key holds the immutable
        # bytes returned by base64.b64decode, so it cannot be wiped in place
        # (see #81/#89): secure_memzero best-effort zeroes any throwaway copy
        # and returns False for the immutable original. All we can additionally
        # do is drop the reference. Do NOT "wipe" by rebinding to a fresh
        # zero-filled bytes object - that is a no-op that only looks secure.
        try:
            if encrypted_private_key is not None:
                secure_memzero(encrypted_private_key)
                encrypted_private_key = None
        except Exception:
            # Last resort cleanup - just remove the reference
            encrypted_private_key = None


def _dual_encryption_file_password(file_password):
    """Normalise a file password for the keystore's dual-encryption layer.

    The decrypt side (``keystore_wrapper.decrypt_file_with_keystore``) hands
    the keystore a ``str`` when the password is valid UTF-8 and the raw bytes
    otherwise; the encrypt side must use the same form or the key could not
    be unwrapped again.

    Args:
        file_password: ``str``, bytes-like or ``None``.

    Returns:
        ``str`` or ``bytes``; ``None`` when no (or an empty) password was given.
        The keystore's key derivation accepts ``str`` only, so a password that
        is not valid UTF-8 is refused by the keystore on both sides.
    """
    if not file_password:
        return None
    if isinstance(file_password, str):
        return file_password
    raw = bytes(file_password)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw


def _keystore_algorithm_key(name) -> str:
    """Comparable form of a KEM algorithm name for matching keystore entries.

    ``kyber768-hybrid``, ``kyber768``, ``ML-KEM-768`` and ``ml-kem-768-hybrid``
    all name the same key type on this line (a command line and a keystore
    entry may carry either spelling). The parameter-set digits are kept, so 512/768/1024 never
    match each other.

    Args:
        name: Algorithm name from the command line or a keystore entry.

    Returns:
        The normalised name, e.g. ``mlkem768``.
    """
    return (
        str(name)
        .lower()
        .replace("-hybrid", "")
        .replace("-", "")
        .replace("_", "")
        .replace("kyber", "mlkem")
    )


def check_keystore_encrypt_options(args) -> None:
    """Refuse option combinations that contradict encrypting to a keystore key.

    Called before any keystore work (gitlab#325).

    Args:
        args: Parsed command-line arguments of an ``encrypt`` run with
            ``--keystore``.

    Raises:
        KeystoreError: with a user-presentable reason in ``details``.
    """
    algorithm = str(getattr(args, "algorithm", "") or "")
    if algorithm.startswith(("hqc-", "mayo-", "cross-")):
        # Only ML-KEM keys are ever taken from (or added to) the keystore. For
        # these the file would record a keystore key id while being encrypted
        # to a throw-away pair.
        raise KeystoreRefusal(
            "--keystore supports the ml-kem algorithms only; use --pqc-keyfile "
            "or --pqc-store-key for this algorithm"
        )
    # 1.4.x: both the ML-KEM spelling and the legacy kyber one name these key types
    if not algorithm.startswith(("ml-kem", "kyber")):
        return
    if not algorithm.endswith("-hybrid"):
        # e.g. ml-kem-768-chacha20: no keystore key can be derived for it
        raise KeystoreRefusal("--keystore supports the ml-kem-*-hybrid algorithms only")
    if getattr(args, "key_id", None) and not os.path.exists(str(getattr(args, "keystore", ""))):
        # nothing to look the id up in; do not create an empty keystore first
        raise KeystoreRefusal("--key-id was given but the keystore file does not exist")
    if getattr(args, "pqc_store_key", False):
        # A keystore key is long-lived and shared by every file encrypted to
        # it. Embedding it (wrapped under ONE file's password) would let that
        # single password open every other file of the same key, and would
        # make the keystore password optional.
        raise KeystoreRefusal(
            "--pqc-store-key cannot be combined with --keystore: the keystore "
            "key would be embedded in the file under the file password alone"
        )
    if getattr(args, "pqc_keyfile", None):
        raise KeystoreRefusal(
            "--pqc-keyfile cannot be combined with --keystore: the file can be "
            "encrypted to one key only"
        )
    if getattr(args, "key_id", None) and getattr(args, "auto_generate_key", False):
        raise KeystoreRefusal("--key-id cannot be combined with --auto-generate-key")


def load_keystore_keypair_for_encryption(args, key_id, file_password=None):
    """Load the key pair of an explicit ``--key-id`` for an encrypt run.

    The file records ``key_id``; it must be encrypted to exactly that entry's
    key or nothing can decrypt it (gitlab#325: the entry used to be ignored
    and the file went to a throw-away pair).

    Args:
        args: Parsed command-line arguments (``keystore``, ``algorithm``,
            ``dual_encrypt_key`` and the keystore password sources).
        key_id: The keystore entry to encrypt to.
        file_password: The file password; required when the entry is
            dual-encrypted.

    Returns:
        tuple: ``(public_key, private_key)``.

    Raises:
        KeystoreError: the keystore or the entry cannot be opened, the entry
            is for another algorithm, or its dual-encryption status does not
            match ``--dual-encrypt-key`` (the file's flag and the entry must
            agree, see gitlab#131 F18). ``details`` carries the reason.
    """
    from .keystore_cli import PQCKeystore

    wanted_dual = bool(getattr(args, "dual_encrypt_key", False))
    file_password = _dual_encryption_file_password(file_password)
    keystore = PQCKeystore(args.keystore)
    try:
        try:
            keystore.load_keystore(get_keystore_password(args))
            entries = {k["key_id"]: k for k in keystore.list_keys()}
        except Exception as error:
            own_text = _refusal_with_own_text(error)
            if own_text is not None:
                raise own_text from None
            raise KeystoreRefusal(
                "the keystore could not be opened (wrong keystore password?)"
            ) from None
        entry = entries.get(key_id) if isinstance(key_id, str) else None
        if entry is None:
            raise KeystoreRefusal("the requested --key-id is not in the keystore")

        if _keystore_algorithm_key(entry["algorithm"]) != _keystore_algorithm_key(args.algorithm):
            raise KeystoreRefusal("the requested --key-id holds a key for another algorithm")
        if bool(entry.get("dual_encryption")) != wanted_dual:
            raise KeystoreRefusal(
                "the requested --key-id is a dual-encrypted key: add --dual-encrypt-key"
                if not wanted_dual
                else "--dual-encrypt-key was given but the requested --key-id is not a "
                "dual-encrypted key"
            )
        if wanted_dual and file_password is None:
            raise KeystoreRefusal("dual encryption was requested but no file password is available")
        try:
            return keystore.get_key(key_id, None, file_password if wanted_dual else None)
        except Exception as e:
            raise KeystoreRefusal(
                "the requested --key-id could not be unlocked"
                + (" with this file password" if wanted_dual else "")
            ) from None
    finally:
        # wipes the master key and the cached private keys
        keystore.close()


def auto_generate_pqc_key(args, hash_config, format_version=3, file_password=None):
    """
    Auto-generate PQC key and add to keystore if needed

    The returned key pair is the one the caller MUST encrypt to: with a
    keystore it is the key whose id this function records in ``hash_config``,
    and encrypting to any other key yields a file the keystore cannot open
    (gitlab#325).

    A private key is never written into ``hash_config``. Embedding it in the
    file is the core's job (``pqc_store_private_key``), which stores it
    encrypted under the file password; a raw key in the structure that
    becomes the file header is exactly what the gitlab#229 gate refuses.

    Args:
        args: Command-line arguments
        hash_config: Hash configuration to update with key ID
        format_version: The format version being used (default: 3)
        file_password: The file password, needed only for dual encryption
            (``args.dual_encrypt_key``). Defaults to ``args.password``.

    Returns:
        tuple: (pqc_keypair, pqc_private_key); (None, None) when the algorithm
        is not an ML-KEM one.

    Raises:
        KeystoreError: a keystore was requested but could not be opened,
            read or updated (there is no fallback to a throw-away key: its
            private key would be stored nowhere and the file would be lost),
            or dual encryption was requested without a file password (it is
            never silently dropped: the file would claim a second factor the
            keystore entry does not enforce).
    """
    if not hasattr(args, "algorithm") or not args.algorithm.startswith(("kyber", "ml-kem")):
        return None, None

    # Check for dual encryption flag
    dual_encryption = False
    file_password = _dual_encryption_file_password(
        file_password if file_password is not None else getattr(args, "password", None)
    )
    if hasattr(args, "dual_encrypt_key") and args.dual_encrypt_key:
        dual_encryption = True
        # gitlab#325: dual encryption without a file password is refused, not
        # silently disabled.
        if file_password is None:
            raise KeystoreRefusal("dual encryption was requested but no file password is available")
        else:
            # Set the dual encryption flag in the appropriate location based on format version
            if format_version == 4:
                # Format version 4 structure
                if not isinstance(hash_config, dict):
                    hash_config = {}

                # Ensure the hash_config includes the proper structure
                hash_config["dual_encryption"] = True  # For backward compatibility

                # Add to the proper location in derivation_config.kdf_config
                if "derivation_config" not in hash_config:
                    hash_config["derivation_config"] = {}
                if "kdf_config" not in hash_config["derivation_config"]:
                    hash_config["derivation_config"]["kdf_config"] = {}

                hash_config["derivation_config"]["kdf_config"]["dual_encryption"] = True
            else:
                # Legacy format (v1-3)
                hash_config["dual_encryption"] = True

            if not getattr(args, "quiet", False):
                eprint(
                    "Enabling dual encryption for key - file will require both keystore and file passwords"
                )

    # Check if we have a keystore
    if hasattr(args, "keystore") and args.keystore:
        keystore = None
        # gitlab#382: one writer at a time from the load to the save. Two
        # first-time encryptions used to start from the same file, and the
        # later save dropped the other run's key (its file was then lost).
        keystore_lock = contextlib.ExitStack()
        try:
            # Get keystore password (before the lock: this may prompt)
            keystore_password = get_keystore_password(args)

            # Import now to avoid circular imports
            from .keystore_cli import (
                KeystoreBusyError,
                KeystoreChangedError,
                KeystoreSecurityLevel,
                PQCKeystore,
                keystore_write_lock,
            )
            from .pqc import PQCipher, check_pqc_support

            # Get algorithm mapping
            pqc_algorithms = check_pqc_support(quiet=getattr(args, "quiet", False))[2]

            # Create the underlying algorithm name without -hybrid
            pqc_algorithm = args.algorithm.replace("-hybrid", "")

            # Create or load keystore. An existing key is looked for WITHOUT
            # the write lock first: an encryption that only reuses a key
            # writes nothing and must not wait for, or fail on, another
            # writer. Only when a keystore or a key has to be added is the
            # lock taken, and the keystore read again under it (another run
            # may have added the key in between).
            public_key = private_key = key_id = None
            unopened_ids = set()  # not tried a second time under the lock
            for locked in (False, True):
                if locked:
                    if keystore is not None:
                        # the first pass found nothing to reuse: drop its copy
                        # of the master key now, not when the object is collected
                        try:
                            keystore.close()
                        except Exception:  # nosec B110 - wiping is best effort
                            pass
                    keystore_lock.enter_context(keystore_write_lock(args.keystore))
                keystore = PQCKeystore(args.keystore)
                if not os.path.exists(args.keystore):
                    if not locked:
                        continue  # a keystore is created under the lock only
                    # gitlab#351: the password of a keystore that is being created
                    from .password_policy import check_additional_new_password

                    if not check_additional_new_password(
                        keystore_password,
                        "Keystore password",
                        force=bool(getattr(args, "force_password", False)),
                        quiet=bool(getattr(args, "quiet", False)),
                        args=args,
                    ):
                        raise KeystoreRefusal(
                            "the new keystore password does not meet the password policy"
                        )
                    if not getattr(args, "quiet", False):
                        eprint(f"Creating new keystore: {args.keystore}")
                    keystore.create_keystore(keystore_password, KeystoreSecurityLevel.STANDARD)
                else:
                    keystore.load_keystore(keystore_password)

                # Check for existing keys - also match dual_encryption status
                keys = keystore.list_keys()
                matching_keys = [
                    k
                    for k in keys
                    if _keystore_algorithm_key(k["algorithm"])
                    == _keystore_algorithm_key(pqc_algorithm)
                    and k.get("dual_encryption", False) == dual_encryption
                ]

                # gitlab#325: take the newest matching entry that actually opens
                # with what we hold. An entry with its own key password, a dual
                # entry sealed under another file password or one without a salt
                # is skipped (a new key is generated below) instead of blocking
                # every later encryption.
                public_key = private_key = key_id = None
                dual_attempts = 0
                for candidate in matching_keys:
                    if not candidate.get("use_master_password", True):
                        continue
                    if dual_encryption:
                        # gitlab#382: each attempt costs a full key derivation
                        if dual_attempts >= MAX_DUAL_KEY_CANDIDATES:
                            if locked and not getattr(args, "quiet", False):
                                eprint(
                                    f"Note: the keystore holds more than {MAX_DUAL_KEY_CANDIDATES} "
                                    "dual-encrypted keys for this algorithm; only the newest "
                                    f"{MAX_DUAL_KEY_CANDIDATES} were tried with this file password. "
                                    "A new key is added; name the key with --key-id to encrypt "
                                    "to an existing one."
                                )
                            break
                        dual_attempts += 1
                    if candidate["key_id"] in unopened_ids:
                        continue
                    try:
                        if dual_encryption:
                            public_key, private_key = keystore.get_key(
                                candidate["key_id"], None, file_password
                            )
                        else:
                            public_key, private_key = keystore.get_key(candidate["key_id"])
                    except KeystoreError:
                        public_key = private_key = None
                        unopened_ids.add(candidate["key_id"])
                        continue
                    key_id = candidate["key_id"]
                    if not getattr(args, "quiet", False):
                        eprint(
                            "Using existing "
                            f"{sanitize_for_display(str(candidate['algorithm']))[:60]} key from keystore"
                        )
                        if dual_encryption:
                            eprint(
                                "This key uses dual encryption (keystore password + file password)"
                            )
                    break

                if key_id is not None:
                    break

            if key_id is None:
                # Generate new key
                if not getattr(args, "quiet", False):
                    eprint(f"Generating new {pqc_algorithm} key for keystore")
                    if dual_encryption:
                        eprint("Using dual encryption for this key")

                # Get base algorithm name (without -hybrid)
                base_algo = args.algorithm.replace("-hybrid", "")

                # Generate keypair
                cipher = PQCipher(base_algo, quiet=getattr(args, "quiet", False))
                public_key, private_key = cipher.generate_keypair()

                # Add to keystore (the file password only for dual encryption)
                key_id = keystore.add_key(
                    algorithm=pqc_algorithm,
                    public_key=public_key,
                    private_key=private_key,
                    use_master_password=True,
                    description=f"Auto-generated {pqc_algorithm} key{' with dual encryption' if dual_encryption else ''}",
                    dual_encryption=dual_encryption,
                    file_password=file_password if dual_encryption else None,
                )

                # Save keystore
                keystore.save_keystore()

                if not getattr(args, "quiet", False):
                    eprint(
                        f"Added new key to keystore with ID: {sanitize_for_display(str(key_id))[:120]}"
                    )

            # Store key ID in metadata based on format version
            if format_version == 6:
                # Format version 6 structure - use new keystore_id location
                if not isinstance(hash_config, dict):
                    hash_config = {}

                if "derivation_config" not in hash_config:
                    hash_config["derivation_config"] = {}

                hash_config["derivation_config"]["keystore_id"] = key_id
            elif format_version == 5:
                # Format version 5 structure (same hierarchical structure as v4)
                if not isinstance(hash_config, dict):
                    hash_config = {}

                # Store key ID in both locations for maximum compatibility
                # In legacy location for backward compatibility
                hash_config["pqc_keystore_key_id"] = key_id

                # In the correct V5 hierarchical structure (same as V4)
                if "derivation_config" not in hash_config:
                    hash_config["derivation_config"] = {}
                if "kdf_config" not in hash_config["derivation_config"]:
                    hash_config["derivation_config"]["kdf_config"] = {}

                hash_config["derivation_config"]["kdf_config"]["pqc_keystore_key_id"] = key_id
            elif format_version == 4:
                # Format version 4 structure
                if not isinstance(hash_config, dict):
                    hash_config = {}

                # Store key ID in both locations for maximum compatibility
                # In legacy location for backward compatibility
                hash_config["pqc_keystore_key_id"] = key_id

                # In the correct V4 hierarchical structure
                if "derivation_config" not in hash_config:
                    hash_config["derivation_config"] = {}
                if "kdf_config" not in hash_config["derivation_config"]:
                    hash_config["derivation_config"]["kdf_config"] = {}

                hash_config["derivation_config"]["kdf_config"]["pqc_keystore_key_id"] = key_id
            else:
                # Legacy format (v1-3)
                hash_config["pqc_keystore_key_id"] = key_id

            # If we're using dual encryption, store that in metadata
            if dual_encryption:
                if format_version == 6:
                    # Format version 6 structure
                    if "derivation_config" not in hash_config:
                        hash_config["derivation_config"] = {}
                    if "kdf_config" not in hash_config["derivation_config"]:
                        hash_config["derivation_config"]["kdf_config"] = {}

                    hash_config["derivation_config"]["kdf_config"]["dual_encryption"] = True
                elif format_version == 5:
                    # Store in both locations for maximum compatibility
                    # Legacy location for backward compatibility
                    hash_config["dual_encryption"] = True

                    # Format version 5 structure (same as v4)
                    if "derivation_config" not in hash_config:
                        hash_config["derivation_config"] = {}
                    if "kdf_config" not in hash_config["derivation_config"]:
                        hash_config["derivation_config"]["kdf_config"] = {}

                    hash_config["derivation_config"]["kdf_config"]["dual_encryption"] = True
                elif format_version == 4:
                    # Store in both locations for maximum compatibility
                    # Legacy location for backward compatibility
                    hash_config["dual_encryption"] = True

                    # Format version 4 structure
                    if "derivation_config" not in hash_config:
                        hash_config["derivation_config"] = {}
                    if "kdf_config" not in hash_config["derivation_config"]:
                        hash_config["derivation_config"]["kdf_config"] = {}

                    hash_config["derivation_config"]["kdf_config"]["dual_encryption"] = True
                else:
                    # Legacy format
                    hash_config["dual_encryption"] = True

            # gitlab#325: --pqc-store-key is honoured by the core, which embeds
            # the private key ENCRYPTED under the file password. Nothing is
            # written here.

            # Wipe the master key and the cached private keys
            keystore.close()
            keystore_lock.close()

            return (public_key, private_key), private_key
        except Exception as e:
            # gitlab#325: fail closed. Falling back to a throw-away key here
            # produced a file encrypted to a key that was stored nowhere.
            keystore_lock.close()
            if getattr(args, "verbose", False):
                logger.info(f"Error with keystore: {type(e).__name__}")
            if keystore is not None:
                keystore.close()
            own_text = _refusal_with_own_text(e)
            if own_text is not None:
                # the path leads through somebody else's link or to no regular
                # file, or the keystore would not load again: the error names
                # the link or the key type
                raise own_text from None
            static_reason = getattr(type(e), "REASON", None)
            if isinstance(e, KeystoreError) and isinstance(static_reason, str):
                # another writer got in the way (KeystoreBusyError /
                # KeystoreChangedError): say so, the text is static
                raise KeystoreRefusal(static_reason) from None
            raise KeystoreRefusal(
                "the keystore could not be opened or updated; refusing to "
                "encrypt to a key that would not be stored"
            ) from None
        except BaseException:
            # Ctrl-C and the like: never leave the keystore lock held
            keystore_lock.close()
            raise

    # No keystore requested: ephemeral key
    if not getattr(args, "quiet", False):
        eprint(f"Using ephemeral key for {args.algorithm}")

    from .pqc import PQCipher

    # Get base algorithm name
    base_algo = args.algorithm.replace("-hybrid", "")

    # Generate keypair
    cipher = PQCipher(base_algo, quiet=getattr(args, "quiet", False))
    public_key, private_key = cipher.generate_keypair()

    # Only the public key is recorded (gitlab#325: never the private key, with
    # or without --pqc-store-key; the core embeds it encrypted when asked to).
    encoded_public_key = base64.b64encode(public_key).decode("utf-8")

    if format_version in (4, 5, 6):
        if "encryption" not in hash_config:
            hash_config["encryption"] = {}

        hash_config["encryption"]["pqc_public_key"] = encoded_public_key
    else:
        # Legacy format
        hash_config["pqc_public_key"] = encoded_public_key

    return (public_key, private_key), private_key
