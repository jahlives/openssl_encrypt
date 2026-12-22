#!/usr/bin/env python3
"""
Wrapper module for PQC keystore integration with crypt_core.py

This module provides enhanced versions of encrypt_file and decrypt_file
that ensure key IDs are properly stored in metadata for keystore integration.
"""

import base64
import json
import os
import tempfile
from typing import Any, Dict, Optional, Tuple, Union

from .crypt_core import decrypt_file as original_decrypt_file
from .crypt_core import encrypt_file as original_encrypt_file
from .crypt_utils import eprint, prompt_password, sanitize_for_display
from .keystore_utils import (
    _coerce_format_version,
    extract_key_id_from_metadata,
    get_pqc_key_for_decryption,
)


class _KeyNotCopied(Exception):
    """The embedded key did not reach the keystore; leave the file's header alone."""


def encrypt_file_with_keystore(
    input_file: str,
    output_file: str,
    password: Union[str, bytes],
    hash_config: Optional[Dict[str, Any]] = None,
    pbkdf2_iterations: int = 100000,
    quiet: bool = False,
    algorithm: str = "aes-gcm",
    pqc_keypair: Optional[Tuple[bytes, bytes]] = None,
    keystore_file: Optional[str] = None,
    keystore_password: Optional[str] = None,
    key_id: Optional[str] = None,
    dual_encryption: bool = False,
    pqc_dual_encryption: bool = False,  # For backward compatibility, prefer using dual_encryption
    force_password: bool = False,
    keystore_policy_args: Any = None,
    **kwargs,
) -> bool:
    """
    Enhanced version of encrypt_file that ensures key ID is properly stored in metadata

    When the written file embeds its (encrypted) private key, a copy of that
    key is put into the keystore. The copy is a convenience: when it is
    refused or fails (the new keystore's password does not meet the policy,
    the keystore is busy, changed on disk or would not load again), the file
    is left exactly as it was written and still holds the key; no success is
    reported for the copy.

    Args:
        input_file: Path to input file
        output_file: Path to output file
        password: Password for encryption
        hash_config: Hash configuration
        pbkdf2_iterations: PBKDF2 iterations of the sequential chain (xor_mode="sequential"); the
            default independent-XOR derivation never runs PBKDF2 and ignores it
        quiet: Whether to suppress output
        algorithm: Encryption algorithm
        pqc_keypair: PQC key pair (public_key, private_key)
        keystore_file: Path to keystore file
        keystore_password: Password for keystore
        key_id: ID of the key to use from keystore
        dual_encryption: Whether to use dual encryption (requires both keystore and file passwords)
        pqc_dual_encryption: Whether to use dual encryption for PQC keys (requires both keystore and file passwords)
        force_password: Accept a password for a keystore that the key copy
            CREATES although it fails the password policy (the encrypt run's
            ``--force-password``)
        keystore_policy_args: The parsed command line of the encrypt run; its
            password-policy options select the policy for that check
        **kwargs: Additional arguments for encrypt_file

    Returns:
        bool: Success or failure
    """
    # gitlab#410: dual encryption with a keystore key ID means "the private
    # key is the keystore's, protected by both passwords". Without the key
    # pair of that key there is nothing to encrypt to: the call used to
    # return True for a file whose header named a keystore key that did not
    # exist and carried no usable private key - nobody could decrypt it.
    _algorithm_name = getattr(algorithm, "value", algorithm)
    if (
        (dual_encryption or pqc_dual_encryption)
        and key_id is not None
        and not (pqc_keypair and pqc_keypair[0])
        and isinstance(_algorithm_name, str)
        and _algorithm_name.startswith(("ml-kem-", "kyber", "hqc-"))
    ):
        from .crypt_errors import UserFacingRefusal

        raise UserFacingRefusal(
            f"Refusing to encrypt with {_algorithm_name}: dual encryption with a keystore "
            "key ID needs the key pair of that keystore key (pqc_keypair=(public_key, "
            "private_key)); none was given, so the file could not be decrypted. Read the "
            "key from the keystore first, or leave key_id out to have a pair generated "
            "and its private key stored in the file."
        )

    # gitlab#416: this function used to build a configuration of its own when
    # it was given none - every stage off, plus the PBKDF2 count of its
    # signature (default 100000). The independent-XOR derivation, which is
    # what a keystore encryption writes unless the caller asks for the
    # sequential chain, never runs PBKDF2: the file got an unstretched key
    # under a header that recorded 100000 PBKDF2 rounds. Now no configuration
    # means the default of encrypt_file, and a configuration the caller gives
    # reaches encrypt_file as it is - with the checks a direct call gets. The
    # caller's dict is never changed.
    from .crypt_core import (
        LATEST_STABLE_FORMAT_VERSION,
        _default_writer_hash_config,
        _routes_independent_xor,
    )

    _xor_mode = kwargs.get("xor_mode")
    _format_version = kwargs.get("format_version")
    if _format_version is None:
        _format_version = 13 if _xor_mode == "sequential" else LATEST_STABLE_FORMAT_VERSION
    # The sequential chain really runs PBKDF2: there the count of the
    # signature keeps the meaning it always had.
    _chain_runs_pbkdf2 = not _routes_independent_xor(_format_version, _xor_mode)

    if hash_config is not None:
        hash_config_copy = dict(hash_config)
        if _chain_runs_pbkdf2 and "pbkdf2_iterations" not in hash_config_copy:
            hash_config_copy["pbkdf2_iterations"] = pbkdf2_iterations
    elif _chain_runs_pbkdf2 and pbkdf2_iterations > 0:
        hash_config_copy = {
            "sha256": 0,
            "sha512": 0,
            "sha3_256": 0,
            "sha3_512": 0,
            "blake2b": 0,
            "shake256": 0,
            "whirlpool": 0,
            "scrypt": {"enabled": False},
            "argon2": {"enabled": False},
            "pbkdf2_iterations": pbkdf2_iterations,
        }
    elif key_id is not None:
        # the key ID travels in the configuration: the default, spelled out
        hash_config_copy = _default_writer_hash_config(_format_version, _xor_mode)
    else:
        hash_config_copy = None  # encrypt_file applies its default

    # If we're using a keystore key, ensure the key ID is in hash_config
    if key_id is not None:
        if not quiet:
            eprint(f"Storing key ID in metadata: {sanitize_for_display(str(key_id))[:120]}")
        hash_config_copy["pqc_keystore_key_id"] = key_id

        # If dual encryption is enabled, set the flag in the metadata
        if dual_encryption:
            if not quiet:
                eprint("Setting dual encryption flag in metadata")
            hash_config_copy["dual_encryption"] = True

            # M7: the legacy password-verification hash (PBKDF2-HMAC-SHA256 at
            # only 10k iterations of the file password, stored in cleartext
            # metadata) is intentionally NOT written. It was a redundant UX
            # pre-check: the dual-encryption AES-GCM tag already authenticates
            # the file password on decrypt (keystore_cli get_key), so the weak
            # hash added nothing but a cheap offline brute-force oracle for the
            # second factor. Files written by older versions still carry it and
            # remain readable (the decrypt path validates it when present).

    # Unify the dual encryption flags for consistency
    use_dual_encryption = dual_encryption or pqc_dual_encryption

    # When dual encryption is used AND a keypair is already provided (i.e. already
    # stored in the keystore), do NOT embed the private key in metadata.  Embedding
    # it and then removing it post-encryption breaks AEAD binding because the
    # metadata used as AAD during encryption would differ from the metadata stored
    # in the file after modification.
    embed_private_key_in_metadata = use_dual_encryption and not (pqc_keypair and key_id)

    # Call the original encrypt_file
    result = original_encrypt_file(
        input_file,
        output_file,
        password,
        hash_config=hash_config_copy,
        pbkdf2_iterations=pbkdf2_iterations,
        quiet=quiet,
        algorithm=algorithm,
        pqc_keypair=pqc_keypair,
        pqc_dual_encrypt_key=embed_private_key_in_metadata,  # Only embed when key not already in keystore
        **kwargs,
    )

    if not result:
        return False

    # If dual encryption is enabled for PQC keys, store the key in keystore and remove from metadata
    # Skip this when the keypair was provided (key is already in keystore, not in metadata)
    # gitlab#410: for the KEM algorithms this branch is not reached any more -
    # the call is refused above when the key pair of the keystore key is
    # missing. It is kept as a second line of defence for whatever else may
    # come here without a pair.
    if use_dual_encryption and key_id is not None and keystore_file is not None and not pqc_keypair:
        if not quiet:
            eprint("Storing PQC key in keystore and removing from metadata")

        try:
            # Read the entire output file (metadata + encrypted data)
            with open(output_file, "rb") as f:
                content = f.read()

            # Find the colon separator
            colon_pos = content.find(b":")
            if colon_pos > 0:
                metadata_b64 = content[:colon_pos]
                encrypted_data = content[colon_pos:]

                try:
                    metadata_json = base64.b64decode(metadata_b64).decode("utf-8")
                    metadata = json.loads(metadata_json)

                    # Get format version
                    format_version = _coerce_format_version(metadata, 3)

                    # Check if private key is in metadata based on format version
                    pqc_private_key_present = False
                    if format_version >= 4:  # v4+ hierarchical metadata (see crypt_core gate fix)
                        # Format version 4/5/6/7/8/9/10 - check in encryption section
                        if "encryption" in metadata and "pqc_private_key" in metadata["encryption"]:
                            pqc_private_key_present = True
                    else:
                        # Legacy format - check in root level
                        if "pqc_private_key" in metadata:
                            pqc_private_key_present = True

                    if pqc_private_key_present:
                        # Import the store_pqc_key_in_keystore function locally to avoid circular imports
                        from .keystore_utils import store_pqc_key_in_keystore

                        # Store the key in the keystore - passing the complete metadata
                        stored_key_id = store_pqc_key_in_keystore(
                            metadata,
                            keystore_file,
                            keystore_password,
                            key_id=key_id,
                            quiet=quiet,
                            force_password=force_password,
                            args=keystore_policy_args,
                        )
                        if stored_key_id is None:
                            # refused or failed (the reason is already
                            # printed): the embedded key is the only copy,
                            # so the header must stay as it was written
                            raise _KeyNotCopied()

                        # Create a clean copy of the metadata to avoid any reference issues
                        import copy

                        clean_metadata = copy.deepcopy(metadata)

                        if (
                            format_version >= 4
                        ):  # v4+ hierarchical metadata (see crypt_core gate fix)
                            # Format version 4/5/6/7/8/9/10 structure
                            # Remove private key fields from encryption section
                            if "encryption" in clean_metadata:
                                keys_to_remove = [
                                    "pqc_private_key",
                                    "pqc_key_salt",
                                    "pqc_key_encrypted",
                                    "pqc_private_key_embedded",
                                ]

                                for key in keys_to_remove:
                                    if key in clean_metadata["encryption"]:
                                        del clean_metadata["encryption"][key]

                                # Ensure the public key is preserved
                                if "pqc_public_key" in metadata["encryption"]:
                                    clean_metadata["encryption"]["pqc_public_key"] = metadata[
                                        "encryption"
                                    ]["pqc_public_key"]

                            # Ensure dual encryption flag is set in kdf_config
                            if (
                                "derivation_config" in clean_metadata
                                and "kdf_config" in clean_metadata["derivation_config"]
                            ):
                                clean_metadata["derivation_config"]["kdf_config"][
                                    "dual_encryption"
                                ] = True

                                # Ensure key ID is in kdf_config
                                clean_metadata["derivation_config"]["kdf_config"][
                                    "pqc_keystore_key_id"
                                ] = key_id

                                # gitlab#131 F18: the legacy weak 10k-PBKDF2
                                # pqc_dual_encrypt_verify hash is no longer trusted
                                # (the file password is authenticated by the
                                # dual-encryption AES-GCM tag). Do NOT propagate it
                                # into normalized/rewritten metadata, so a
                                # re-processed file drops the brute-forceable hash
                                # instead of carrying it forward.
                        else:
                            # Format version 1-3 structure
                            # Remove the private key from the metadata using a completely new metadata object
                            # This approach avoids potential reference issues with nested structures
                            keys_to_remove = [
                                "pqc_private_key",
                                "pqc_key_salt",
                                "pqc_key_encrypted",
                                "pqc_private_key_embedded",  # Also remove this flag
                            ]

                            # Create a completely new metadata object with only the fields we want to keep
                            clean_metadata = {
                                "format_version": metadata.get("format_version", 3),
                                "salt": metadata.get("salt", ""),
                                "hash_config": {},
                                "pbkdf2_iterations": metadata.get("pbkdf2_iterations", 100000),
                                "original_hash": metadata.get("original_hash", ""),
                                "encrypted_hash": metadata.get("encrypted_hash", ""),
                                "algorithm": metadata.get("algorithm", ""),
                            }

                            # Copy only the hash_config fields we want to keep
                            for k, v in metadata.get("hash_config", {}).items():
                                if k not in keys_to_remove:
                                    clean_metadata["hash_config"][k] = v

                            # Ensure the important flags are preserved
                            if "hash_config" in metadata:
                                # Ensure dual encryption flags are consistent
                                if (
                                    "pqc_dual_encrypt_key" in metadata["hash_config"]
                                    or dual_encryption
                                ):
                                    clean_metadata["hash_config"]["dual_encryption"] = True

                                # Ensure key ID is preserved
                                if "pqc_keystore_key_id" in metadata["hash_config"]:
                                    clean_metadata["hash_config"]["pqc_keystore_key_id"] = metadata[
                                        "hash_config"
                                    ]["pqc_keystore_key_id"]

                                # Copy the public key
                                if "pqc_public_key" in metadata["hash_config"]:
                                    clean_metadata["hash_config"]["pqc_public_key"] = metadata[
                                        "hash_config"
                                    ]["pqc_public_key"]

                        # Write the updated metadata back atomically (temp file +
                        # os.replace) so a crash mid-write cannot corrupt or
                        # truncate the output file (#78).
                        new_metadata_json = json.dumps(clean_metadata)
                        new_metadata_b64 = base64.b64encode(new_metadata_json.encode("utf-8"))

                        # gitlab#423: an exclusive, owner-only sibling with a random
                        # name. The predictable "<output>.tmp" was opened with a
                        # plain open(): a link planted there took the ciphertext,
                        # and the file had the mode the umask gives.
                        _tmp_fd, tmp_output = tempfile.mkstemp(
                            prefix="." + os.path.basename(output_file) + ".",
                            suffix=".tmp",
                            dir=os.path.dirname(os.path.abspath(output_file)),
                        )
                        try:
                            with os.fdopen(_tmp_fd, "wb") as f:
                                f.write(new_metadata_b64)
                                f.write(encrypted_data)
                                f.flush()
                                os.fsync(f.fileno())
                            os.replace(tmp_output, output_file)
                        finally:
                            if os.path.lexists(tmp_output):
                                try:
                                    os.remove(tmp_output)
                                except OSError:
                                    pass

                        # Verify removal was successful
                        with open(output_file, "rb") as f:
                            verify_content = f.read(8192)

                        verify_metadata_b64 = verify_content[: verify_content.find(b":")]
                        verify_metadata_json = base64.b64decode(verify_metadata_b64).decode("utf-8")
                        verify_metadata = json.loads(verify_metadata_json)

                        private_key_still_present = False
                        if format_version == 4:
                            # Check encryption section for format version 4
                            if (
                                "encryption" in verify_metadata
                                and "pqc_private_key" in verify_metadata["encryption"]
                            ):
                                private_key_still_present = True
                        else:
                            # Check hash_config for older versions
                            if "hash_config" in verify_metadata and any(
                                key in verify_metadata["hash_config"] for key in keys_to_remove
                            ):
                                private_key_still_present = True

                        if private_key_still_present:
                            if not quiet:
                                eprint(
                                    "WARNING: Unable to completely remove private key from metadata!"
                                )
                        else:
                            if not quiet:
                                eprint(
                                    "Successfully stored PQC key in keystore and removed from metadata"
                                )
                except _KeyNotCopied:
                    if not quiet:
                        eprint(
                            "The PQC key was not copied to the keystore; "
                            "the file keeps its embedded (encrypted) key"
                        )
                except Exception as e:
                    if not quiet:
                        eprint(
                            f"Warning: Error processing metadata: {sanitize_for_display(str(e))}"
                        )
        except Exception as e:
            if not quiet:
                eprint(
                    f"Warning: Error storing PQC key in keystore: {sanitize_for_display(str(e))}"
                )
                eprint("Continuing with the private key stored in metadata for safety")

    # Verify that the key ID and dual encryption flag are in the metadata
    if key_id is not None:
        # Open the encrypted file and check metadata
        with open(output_file, "rb") as f:
            content = f.read(8192)  # Read enough for the header - increased for large keys

        # Find the colon separator
        colon_pos = content.find(b":")
        if colon_pos > 0:
            metadata_b64 = content[:colon_pos]
            try:
                metadata_json = base64.b64decode(metadata_b64).decode("utf-8")

                try:
                    metadata = json.loads(metadata_json)
                    need_update = False
                    format_version = metadata.get("format_version", 3)

                    if format_version == 5:
                        # For format version 5, use the same structure as v4 (derivation_config.kdf_config)
                        if "derivation_config" not in metadata:
                            metadata["derivation_config"] = {}
                        if "kdf_config" not in metadata["derivation_config"]:
                            metadata["derivation_config"]["kdf_config"] = {}

                        kdf_config = metadata["derivation_config"]["kdf_config"]

                        # Check if key ID is missing
                        if (
                            "pqc_keystore_key_id" not in kdf_config
                            or kdf_config["pqc_keystore_key_id"] != key_id
                        ):
                            if not quiet:
                                eprint("Key ID not found in metadata, adding it to kdf_config (v5)")
                            kdf_config["pqc_keystore_key_id"] = key_id
                            need_update = True

                        # Check if dual_encryption flag is missing
                        if dual_encryption and "dual_encryption" not in kdf_config:
                            if not quiet:
                                eprint(
                                    "Dual encryption flag missing from metadata, adding it to kdf_config (v5)"
                                )
                            kdf_config["dual_encryption"] = True
                            need_update = True
                    elif format_version == 4:
                        # For format version 4, check in derivation_config.kdf_config
                        if "derivation_config" not in metadata:
                            metadata["derivation_config"] = {}
                        if "kdf_config" not in metadata["derivation_config"]:
                            metadata["derivation_config"]["kdf_config"] = {}

                        kdf_config = metadata["derivation_config"]["kdf_config"]

                        # Check if key ID is missing
                        if (
                            "pqc_keystore_key_id" not in kdf_config
                            or kdf_config["pqc_keystore_key_id"] != key_id
                        ):
                            if not quiet:
                                eprint("Key ID not found in metadata, adding it to kdf_config")
                            kdf_config["pqc_keystore_key_id"] = key_id
                            need_update = True

                        # Check if dual_encryption flag is missing
                        if dual_encryption and "dual_encryption" not in kdf_config:
                            if not quiet:
                                eprint(
                                    "Dual encryption flag missing from metadata, adding it to kdf_config"
                                )
                            kdf_config["dual_encryption"] = True
                            need_update = True
                    else:
                        # For format version 1-3, check in hash_config
                        # Check if key ID is missing
                        if "hash_config" in metadata and (
                            "pqc_keystore_key_id" not in metadata["hash_config"]
                            or metadata["hash_config"]["pqc_keystore_key_id"] != key_id
                        ):
                            if not quiet:
                                eprint("Key ID not found in metadata, adding it manually")

                            # Key ID is missing from metadata, add it
                            if "hash_config" not in metadata:
                                metadata["hash_config"] = {}

                            metadata["hash_config"]["pqc_keystore_key_id"] = key_id
                            need_update = True

                        # Check if dual_encryption flag is missing
                        if dual_encryption and (
                            "hash_config" in metadata
                            and "dual_encryption" not in metadata["hash_config"]
                        ):
                            if not quiet:
                                eprint("Dual encryption flag missing from metadata, adding it")

                            if "hash_config" not in metadata:
                                metadata["hash_config"] = {}

                            metadata["hash_config"]["dual_encryption"] = True
                            need_update = True

                    # If we need to update the metadata, rewrite the file
                    if need_update:
                        # Convert back to JSON and base64
                        new_metadata_json = json.dumps(metadata)
                        new_metadata_b64 = base64.b64encode(new_metadata_json.encode("utf-8"))

                        # Rewrite the file with updated metadata
                        with open(output_file, "rb") as f:
                            full_content = f.read()

                        # gitlab#423: the output was re-opened by path with a
                        # plain open(); it goes through the writer of every
                        # other output (the user's own regular file, no link)
                        from .crypt_utils import open_distinct_output

                        with open_distinct_output(output_file) as f:
                            f.write(new_metadata_b64)
                            f.write(full_content[colon_pos:])

                        if not quiet:
                            if dual_encryption:
                                eprint("Updated metadata with key ID and dual encryption flag")
                            else:
                                eprint("Updated metadata with key ID")
                except json.JSONDecodeError:
                    if not quiet:
                        eprint("Warning: Could not parse metadata as JSON")
            except Exception as e:
                if not quiet:
                    eprint(f"Warning: Error checking metadata: {sanitize_for_display(str(e))}")

    # Verify with our extract function
    extracted_key_id = extract_key_id_from_metadata(output_file, False)
    if key_id is not None and extracted_key_id != key_id and not quiet:
        eprint(
            f"Warning: Key ID in metadata ({sanitize_for_display(str(extracted_key_id))[:120]}) "
            + f"doesn't match original key ID ({sanitize_for_display(str(key_id))[:120]})"
        )

    return True


def decrypt_file_with_keystore(
    input_file: str,
    output_file: str,
    password: Union[str, bytes],
    quiet: bool = False,
    pqc_private_key: Optional[bytes] = None,
    keystore_file: Optional[str] = None,
    keystore_password: Optional[str] = None,
    key_id: Optional[str] = None,
    dual_encryption: bool = False,
    **kwargs,
) -> bool:
    """
    Enhanced version of decrypt_file that automatically extracts key ID from metadata

    Args:
        input_file: Path to input file
        output_file: Path to output file
        password: Password for decryption
        quiet: Whether to suppress output
        pqc_private_key: PQC private key
        keystore_file: Path to keystore file
        keystore_password: Password for keystore
        key_id: ID of the key to use from keystore
        dual_encryption: Whether this file uses dual encryption
        **kwargs: Additional arguments for decrypt_file

    Returns:
        bool: Success or failure
    """
    # Read the metadata first to determine format version and other details
    format_version = 1
    metadata = None
    try:
        with open(input_file, "rb") as f:
            content = f.read(8192)  # Read enough for the header

        # Find the colon separator
        colon_pos = content.find(b":")
        if colon_pos > 0:
            metadata_b64 = content[:colon_pos]
            try:
                metadata_json = base64.b64decode(metadata_b64).decode("utf-8")
                metadata = json.loads(metadata_json)
                format_version = _coerce_format_version(metadata, 1)
                if not quiet:
                    eprint(f"Detected format version: {format_version}")
            except Exception:
                pass  # Ignore parsing errors
    except Exception:
        pass  # Ignore file reading errors

    # Check for dual encryption in metadata if not explicitly specified
    if not dual_encryption:
        # Check if this file uses dual encryption
        if metadata:
            # Check based on format version
            if format_version >= 4:  # v4+ hierarchical metadata (see crypt_core gate fix)
                # Version 4/5/6/7/8/9/10 format - check in derivation_config.kdf_config
                if (
                    "derivation_config" in metadata
                    and "kdf_config" in metadata["derivation_config"]
                    and "dual_encryption" in metadata["derivation_config"]["kdf_config"]
                ):
                    dual_encryption = metadata["derivation_config"]["kdf_config"]["dual_encryption"]
                    if dual_encryption and not quiet:
                        version_label = f" (v{format_version})" if format_version != 4 else ""
                        eprint(
                            f"File uses dual encryption - requires both keystore and file passwords{version_label}"
                        )
            else:
                # Version 3 format - check in hash_config
                if "hash_config" in metadata and "dual_encryption" in metadata["hash_config"]:
                    dual_encryption = metadata["hash_config"]["dual_encryption"]
                    if dual_encryption and not quiet:
                        eprint(
                            "File uses dual encryption - requires both keystore and file passwords"
                        )
        else:
            # Try reading the metadata manually
            try:
                with open(input_file, "rb") as f:
                    content = f.read(8192)  # Read enough for the header

                # Find the colon separator
                colon_pos = content.find(b":")
                if colon_pos > 0:
                    metadata_b64 = content[:colon_pos]
                    try:
                        metadata_json = base64.b64decode(metadata_b64).decode("utf-8")
                        metadata = json.loads(metadata_json)

                        # Check for dual encryption flag, handling v3, v4, v5, v6, v7, v8, v9, and v10 formats
                        format_version = _coerce_format_version(metadata, 1)
                        if (
                            format_version >= 4
                        ):  # v4+ hierarchical metadata (see crypt_core gate fix)
                            # Version 4/5/6/7/8/9/10 format - check in derivation_config.kdf_config
                            if (
                                "derivation_config" in metadata
                                and "kdf_config" in metadata["derivation_config"]
                                and "dual_encryption" in metadata["derivation_config"]["kdf_config"]
                            ):
                                dual_encryption = metadata["derivation_config"]["kdf_config"][
                                    "dual_encryption"
                                ]
                                if dual_encryption and not quiet:
                                    version_label = (
                                        f" (v{format_version})" if format_version != 4 else ""
                                    )
                                    eprint(
                                        f"File uses dual encryption - requires both keystore and file passwords{version_label}"
                                    )
                        else:
                            # Version 3 format - check in hash_config
                            if (
                                "hash_config" in metadata
                                and "dual_encryption" in metadata["hash_config"]
                            ):
                                dual_encryption = metadata["hash_config"]["dual_encryption"]
                                if dual_encryption and not quiet:
                                    eprint(
                                        "File uses dual encryption - requires both keystore and file passwords"
                                    )
                    except Exception:
                        pass  # Ignore parsing errors
            except Exception:
                pass  # Ignore file reading errors

    # If dual encryption is enabled, verify the file password using the hash in metadata
    if dual_encryption:
        try:
            # Read the metadata again (or use what we already read)
            if not "metadata" in locals() or metadata is None:
                with open(input_file, "rb") as f:
                    content = f.read(8192)  # Read enough for the header

                # Find the colon separator
                colon_pos = content.find(b":")
                if colon_pos > 0:
                    metadata_b64 = content[:colon_pos]
                    metadata_json = base64.b64decode(metadata_b64).decode("utf-8")
                    metadata = json.loads(metadata_json)

            # First check if we have a valid password
            if password is None:
                if not quiet:
                    eprint("ERROR: No password provided for dual-encrypted file")
                raise ValueError("File password is required for dual-encrypted files")

            # Convert string password to bytes if needed
            pw_verify_bytes = password
            if isinstance(password, str):
                pw_verify_bytes = password.encode("utf-8")

            # Validate password length
            if len(pw_verify_bytes) < 8:  # Require at least 8 characters
                if not quiet:
                    eprint(
                        "ERROR: File password is too short for dual-encryption (minimum 8 characters)"
                    )
                raise ValueError("File password is too short for dual-encryption")

            # gitlab#131 F18: legacy files (pre-M7) carry a weak 10k-PBKDF2
            # pqc_dual_encrypt_verify hash in cleartext metadata as a
            # file-password pre-check. That hash is brute-forceable offline from
            # the file alone, and recomputing/trusting it here added no real
            # security: the file password is authenticated downstream by the
            # dual-encryption AES-GCM tag during key retrieval
            # (keystore_cli.PQCKeystore.get_key), which derives the file key with
            # the keystore's own Argon2id KDF and is not brute-forceable offline.
            # So the weak verifier is no longer recomputed or trusted here. The
            # only state where the AES-GCM tag would NOT gate the file password —
            # a file that claims dual encryption backed by a non-dual keystore
            # entry (a metadata/keystore mismatch) — is now failed closed inside
            # get_key, so removing this pre-check cannot let a wrong file password
            # through. Post-M7 files carry no verifier at all. Legacy files still
            # decrypt unchanged; re-encrypt them to drop the weak hash from
            # metadata (SECURITY.md ADVISORY 2026-09).
            if kwargs.get("verbose"):
                eprint(
                    "File password will be authenticated by the dual-encryption "
                    "AES-GCM tag during key retrieval"
                )

        except ValueError as ve:
            # Re-raise these as they're expected for validation failures
            raise ve
        except Exception as e:
            if not quiet:
                eprint(f"Warning: Error in password verification: {sanitize_for_display(str(e))}")

    # If key_id is not provided, try to extract it from metadata
    if key_id is None and keystore_file is not None:
        extracted_key_id = extract_key_id_from_metadata(input_file, not quiet)

        if extracted_key_id:
            if not quiet:
                eprint(
                    f"Using key ID from metadata: {sanitize_for_display(str(extracted_key_id))[:120]}"
                )
            key_id = extracted_key_id

    # Try to get the PQC key using our improved helper function
    if keystore_file is not None and key_id is not None and key_id != "EMBEDDED_PRIVATE_KEY":
        import getpass

        from .keystore_utils import get_pqc_key_for_decryption

        # Create minimal args object for get_pqc_key_for_decryption
        class SimpleArgs:
            pass

        args = SimpleArgs()
        args.keystore = keystore_file
        args.keystore_password = keystore_password
        args.input = input_file
        args.password = password
        args.quiet = quiet
        args.verbose = kwargs.get("verbose", False)

        # Get the key using our improved helper, passing the metadata we already extracted
        pqc_keypair, retrieved_private_key, extracted_key_id = get_pqc_key_for_decryption(
            args, None, metadata
        )

        # Only update the private key if we got one
        if retrieved_private_key:
            if not quiet:
                eprint("Successfully retrieved PQC key for decryption using helper function")
            pqc_private_key = retrieved_private_key

            # Update the key_id in case it was found by the helper
            if extracted_key_id and not key_id:
                key_id = extracted_key_id
        elif not quiet:
            eprint("Trying alternative approach to retrieve private key")

    # If we don't have a private key yet, try the classic keystore approach
    if pqc_private_key is None and key_id is not None and keystore_file is not None:
        import getpass

        from .keystore_cli import KeyNotFoundError, PQCKeystore

        # Check if keystore file exists
        if not os.path.exists(keystore_file):
            if not quiet:
                eprint(f"Error: Keystore file not found at {keystore_file}")
            if dual_encryption:
                raise ValueError(f"Keystore not found at {keystore_file}")
        else:
            try:
                keystore = PQCKeystore(keystore_file)

                # If no keystore password provided, prompt for it
                if keystore_password is None:
                    keystore_password = prompt_password("Enter keystore password: ")

                keystore.load_keystore(keystore_password)

                # Debug - print keys in keystore
                if kwargs.get("verbose", False):
                    try:
                        keys = keystore.list_keys()
                        if not quiet:
                            eprint(f"Keys in keystore: {len(keys)}")
                            for k in keys:
                                eprint(
                                    f"  - {sanitize_for_display(str(k['key_id']))[:120]} ({k.get('algorithm', 'unknown')})"
                                )

                        # Check if key ID exists
                        if key_id not in [k["key_id"] for k in keys]:
                            if not quiet:
                                eprint(
                                    f"Key ID {sanitize_for_display(str(key_id))[:120]} not found in keystore"
                                )
                    except Exception as le:
                        if not quiet and kwargs.get("verbose", False):
                            eprint(f"Error listing keys: {sanitize_for_display(str(le))}")

                # Determine if we need to pass the file password for dual encryption
                file_password_for_key = None
                if dual_encryption:
                    # For dual-encrypted keys, we need to pass the file password
                    if isinstance(password, bytes):
                        # Convert bytes to string if needed
                        try:
                            file_password_for_key = password.decode("utf-8")
                        except UnicodeDecodeError:
                            # If we can't decode as UTF-8, use as bytes
                            file_password_for_key = password
                    else:
                        file_password_for_key = password

                    if not quiet:
                        eprint("Using file password for dual-encrypted key")

                    # Verify the file password format
                    if not file_password_for_key:
                        raise ValueError("File password is required for dual-encrypted files")

                # Get the key with file password for dual encryption
                try:
                    _, private_key = keystore.get_key(key_id, None, file_password_for_key)
                except Exception as e:
                    error_msg = str(e).lower()
                    # Check for various password/decryption error messages
                    if dual_encryption and (
                        "incorrect file password" in error_msg
                        or "invalid" in error_msg
                        or "failed to handle dual encryption" in error_msg
                        or "could not decrypt" in error_msg
                    ):
                        # This is an expected error for incorrect file passwords with dual encryption
                        if not quiet:
                            eprint(
                                f"Dual encryption verification failed: {sanitize_for_display(str(e))}"
                            )
                        raise ValueError(
                            "Invalid password for dual-encrypted key - password authentication failed"
                        )
                    else:
                        # Pass through other errors
                        raise

                if not quiet:
                    eprint(
                        f"Retrieved private key for key ID {sanitize_for_display(str(key_id))[:120]} from keystore"
                    )
                    if dual_encryption:
                        eprint("Key successfully decrypted with both keystore and file passwords")

                pqc_private_key = private_key
            except Exception as e:
                if not quiet:
                    eprint(f"Error retrieving key from keystore: {sanitize_for_display(str(e))}")
                # Re-raise for dual-encrypted files that require keystore access
                if dual_encryption:
                    raise ValueError("Failed to retrieve key from keystore for dual-encrypted file")

    # First check if we need a keystore but couldn't get the key
    if (
        dual_encryption
        and key_id is not None
        and key_id != "EMBEDDED_PRIVATE_KEY"
        and pqc_private_key is None
    ):
        if not keystore_file or not os.path.exists(keystore_file):
            if not quiet:
                eprint(
                    "ERROR: This file requires a keystore for decryption but no valid keystore was provided."
                )
            raise ValueError(f"Keystore not found at {keystore_file}")
        if not quiet:
            eprint(
                "ERROR: Unable to retrieve key from keystore. Make sure both keystore and file passwords are correct."
            )
        raise ValueError(
            "Failed to retrieve key from keystore for dual-encrypted file - password verification failed"
        )

    # Check if we have the pqc_private_key before proceeding
    if (
        dual_encryption
        and key_id is not None
        and key_id != "EMBEDDED_PRIVATE_KEY"
        and pqc_private_key is None
    ):
        if not quiet:
            eprint("ERROR: This file is dual-encrypted but no private key was found.")
        raise ValueError("Unable to retrieve private key for dual-encrypted file")

    # Call the original decrypt_file with improved error handling
    try:
        # If we got a pqc_private_key from our helper function, use it
        if "pqc_private_key" not in locals() or pqc_private_key is None:
            # We might still have a private key in kwargs
            pqc_private_key = kwargs.get("pqc_private_key")

        if not quiet and pqc_private_key:
            eprint("Using PQC private key for decryption")

        result = original_decrypt_file(
            input_file,
            output_file,
            password,
            quiet=quiet,
            pqc_private_key=pqc_private_key,  # Pass the retrieved private key
            **kwargs,
        )

        # If this was a dual-encrypted file and we succeeded without keystore access,
        # this suggests the private key is still in the metadata - raise an error
        if (
            dual_encryption
            and keystore_file is not None
            and not os.path.exists(keystore_file)
            and result
        ):
            if not quiet:
                eprint(
                    "WARNING: Decryption succeeded without keystore. This suggests the private key is still in the metadata."
                )
            raise ValueError(
                "Decryption succeeded without keystore, but private key not found. This suggests a bug in the dual encryption logic."
            )

        return result
    except Exception as e:
        error_msg = str(e).lower()
        # Check if this might be a password error from dual encryption
        if dual_encryption and (
            "invalid input" in error_msg
            or "invalid parameter" in error_msg
            or "decryption failed" in error_msg
            or "invalid file password" in error_msg
            or "mac" in error_msg
            or "verification" in error_msg
        ):
            if not quiet:
                eprint(
                    f"Decryption failed - possible invalid file password: {sanitize_for_display(str(e))}"
                )
            raise ValueError("Password verification failed for decryption - invalid password")
        else:
            # Re-raise the original error
            raise
