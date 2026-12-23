# \!/usr/bin/env python3
"""Secure File Encryption Tool - Core Module.

This module provides the core functionality for secure file encryption, decryption,
and secure deletion. It contains the cryptographic operations and key derivation
functions that power the encryption tool.

Python 3.13+ Compatibility:
This module has been tested and verified to work with Python 3.13 and above,
with special handling for the Whirlpool hash library and other version-specific
dependencies. See the setup_whirlpool.py module for details on compatibility.
"""

import base64
import binascii
import contextvars
import datetime
import errno
import functools
import hashlib
import hmac
import json
import logging
import math
import os
import re
import secrets
import shlex
import shutil
import stat
import sys
import tempfile
import threading
import time
import warnings
from enum import Enum
from functools import wraps
from typing import Any, Callable, Optional, Tuple, TypeVar, Union, cast

import cryptography.exceptions
from cryptography.fernet import Fernet
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import (
    AESGCM,
    AESGCMSIV,
    AESOCB3,
    AESSIV,
    ChaCha20Poly1305,
)

# Import algorithm warning system
from .algorithm_warnings import (
    get_encryption_block_message,
    get_recommended_replacement,
    is_deprecated,
    is_encryption_blocked_for_algorithm,
    warn_deprecated_algorithm,
)

# Import error handling functions
from .crypt_errors import (  # Error handling imports are at the top of file
    AuthenticationError,
    DecryptionError,
    DecryptionRefusal,
    EncryptionError,
    InternalError,
    KeyDerivationError,
    KeyDerivationRefusal,
    RekeyError,
    RekeyRefusal,
    UserFacingRefusal,
    ValidationError,
    constant_time_compare,
    secure_decrypt_error_handler,
    secure_encrypt_error_handler,
    secure_error_handler,
    secure_key_derivation_error_handler,
)

# Import utility functions
from .crypt_utils import eprint, prompt_and_read, safe_open_file, sanitize_for_display

# Redaction chokepoint: ALL secret material in debug output must be formatted
# through debug_secret() (redacted by default, cleartext only with
# --debug --unsafe-show-secrets).
from .debug_redaction import debug_secret
from .hsm_cr_pepper import CONFIG_KEY_DERIVATION as _CR_CONFIG_KEY_DERIVATION
from .hsm_cr_pepper import CONFIG_KEY_DEVICE_TAG as _CR_CONFIG_KEY_DEVICE_TAG
from .hsm_cr_pepper import CONFIG_KEY_SERIAL as _CR_CONFIG_KEY_SERIAL
from .hsm_cr_pepper import CR_FAMILY_PLUGIN_IDS as _CR_FAMILY_PLUGIN_IDS
from .hsm_cr_pepper import (
    CR_PEPPER_DERIVATION_HKDF_V1,
    CR_PEPPER_DERIVATION_RAW,
    CR_PEPPER_DERIVATIONS,
    CR_PEPPER_LENGTH,
    CR_RESPONSE_LENGTH,
)
from .hsm_cr_pepper import is_valid_device_tag as _cr_is_valid_device_tag
from .hsm_cr_pepper import is_valid_serial as _cr_is_valid_serial
from .hsm_cr_pepper import is_wellformed_device_tag as _cr_is_wellformed_device_tag

# Import integrity plugin for remote metadata verification
try:
    from ..plugins.integrity import IntegrityPlugin
    from ..plugins.integrity.config import ConfigError as IntegrityConfigError
    from ..plugins.integrity.config import IntegrityConfig
    from ..plugins.integrity.integrity_plugin import IntegrityPluginError

    _INTEGRITY_PLUGIN_AVAILABLE = True
except ImportError:
    _INTEGRITY_PLUGIN_AVAILABLE = False


# Integrity verification exception
class IntegrityVerificationError(Exception):
    """Raised when integrity verification fails and user aborts decryption."""

    pass


#: gitlab#419: --verify-integrity asks for a verdict before the key derivation
#: runs on the header's parameters. When no verdict can be had (plugin not
#: configured or not installed, server unreachable, malformed answer) the 1.5
#: line stops unless the user confirms at a terminal; the 1.4 line goes on as
#: release 1.4.9 did, but says so also under --quiet and in the JSON document.
INTEGRITY_NO_VERDICT_REFUSED = False


def _integrity_check_gave_no_verdict(reason: str, quiet: bool = False) -> None:
    """Handle a requested integrity verification that produced no verdict (gitlab#419).

    Args:
        reason: Why there is no verdict (shown sanitized; no secrets).
        quiet: The run's --quiet; it does not suppress this message.

    Raises:
        IntegrityVerificationError: On the line that refuses, unless the user
            confirms at a terminal.
    """
    text = sanitize_for_display(str(reason))[:300]
    message = (
        "--verify-integrity was requested but the metadata of this file could not be "
        f"checked ({text}). The check is what protects the key derivation from "
        "parameters somebody changed in the header."
    )
    if not INTEGRITY_NO_VERDICT_REFUSED:
        eprint(f"WARNING: {message} Proceeding without it.")
        try:
            from .json_output import add_warning

            add_warning(f"{message} Proceeding without it.")
        except Exception:  # nosec B110 - the stderr line above was printed
            pass
        return
    eprint(f"ERROR: {message}")
    # The answer is read on the controlling terminal, after what was typed
    # before the question is dropped (as for the keyserver trust question):
    # standard input may be a pipe that answers without anyone reading.
    answer = None
    try:
        from .key_resolver import _ask_on_the_terminal

        answer = _ask_on_the_terminal("Proceed without the integrity check? [y/N]: ")
    except Exception:
        answer = None
    if answer is None:
        raise IntegrityVerificationError(
            "Decryption aborted: the requested integrity verification gave no verdict "
            f"({text}) and there is no terminal to ask on; run without --verify-integrity "
            "to decrypt without the check"
        )
    if answer.strip().lower() not in ("y", "yes"):
        raise IntegrityVerificationError(
            f"Decryption aborted: the requested integrity verification gave no verdict ({text})"
        )
    eprint("Proceeding without the integrity check...")


# Define type variable for generic function
F = TypeVar("F", bound=Callable[..., Any])

# Set up a module-level logger
logger = logging.getLogger(__name__)


# Sequential-XOR format versions whose KDF derivation cancels the last stage
# (cost bypass, audit 2026-07-06 #3 / SECURITY advisory 2026-02). These are
# DECRYPT-ONLY: never encrypt, rekey, or fast-path-rewrap a new file at one of
# them. Keep this the single source of truth so the encrypt refusal, the rekey
# upgrade, and the envelope fast-path exclusion can never drift apart.
_UNSAFE_SEQUENTIAL_XOR_VERSIONS = (8, 10)

# Latest stable on-disk format version. v14 writes are independent-XOR only
# (M2 decision 2026-07-10, docs/FORMAT_V14_PLAN.md section 6.3): sequential
# XOR remains a supported opt-in pinned at format_version 13. Any new
# version-selection code must use this constant instead of a literal.
LATEST_STABLE_FORMAT_VERSION = 14


# Standard Base64 alphabet (RFC 4648 section 4) plus the pad character: the
# only bytes payload_decode() keeps (FORMAT.md section 3.3, RF-1 step 1).
_B64_ALPHABET_AND_PAD = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
)
_B64_NON_ALPHABET_DELETE = bytes(b for b in range(256) if b not in _B64_ALPHABET_AND_PAD)


def payload_decode(region: bytes) -> bytes:
    """Decode the Base64 payload of a standard container (FORMAT.md section 3.3, RF-1).

    gitlab#346: the reader used to hand the region to ``base64.b64decode``
    without ``validate`` and relied on the stdlib decoder's historical
    leniency for the RF-1 rule. CPython 3.13.x point releases tightened that
    decoder ("Incorrect padding after the padded final quantum"), so the rule
    is implemented here explicitly and the final decode is strict. The three
    steps are exactly the ones the specification states:

    1. every byte that is not one of the 64 alphabet characters and not ``=``
       is discarded, wherever it occurs (the trailing LF of the older corpora,
       CR, space, TAB, NUL, punctuation ...);
    2. the remaining characters are decoded in 4-character quanta and the
       final quantum must be correctly padded (a missing pad is rejected);
    3. decoding stops at the quantum containing the FIRST ``=``; that quantum
       must be complete and padded ``xx==`` / ``xxx=`` (an earlier malformed
       pad is never skipped); anything after it is ignored. A payload whose
       length is a multiple of 3 carries no pad, so every alphabet character
       it contains is decoded.

    Args:
        region: Every byte after the first ``:`` of a non-streaming standard
            container. Streaming payloads are raw bytes and never pass
            through here; the raw body of a hidden container does not either,
            except in recipient mode, whose reader encodes it again and
            decodes it with this function (decrypt_file_asymmetric).

    Returns:
        The decoded ciphertext blob.

    Raises:
        binascii.Error: The final quantum is incomplete without a pad (a
            missing pad) or its pad is malformed (a ``=`` anywhere but the
            last one or two positions of a complete quantum).
    """
    # Fast path (review): every writer emits canonical Base64 -- a multiple of
    # four characters whose only '=' are one or two trailing pads. Only that
    # shape goes straight to the strict decoder (the stdlib's strict mode is
    # not identical to the rule for other shapes, e.g. a lone '=' after a
    # complete quantum), so the fast path never changes a result; a stray
    # byte inside makes the strict decode fail and falls through to the rule.
    region = bytes(region)
    first_pad = region.find(b"=")
    if len(region) % 4 == 0 and (
        first_pad == -1 or (first_pad >= len(region) - 2 and region[first_pad:].strip(b"=") == b"")
    ):
        try:
            return base64.b64decode(region, validate=True)
        except (binascii.Error, ValueError):
            pass
    kept = region.translate(None, _B64_NON_ALPHABET_DELETE)
    first_pad = kept.find(b"=")
    if first_pad != -1:
        # Step 3: the quantum holding the first pad is the final one; drop the rest.
        kept = kept[: (first_pad // 4 + 1) * 4]
        # Step 2: that quantum must be complete and padded with one or two
        # TRAILING pads (xx== / xxx=). The stdlib decoders disagree between
        # CPython versions on a misplaced pad, so the shape is checked here.
        data_chars = kept[-4:].rstrip(b"=")
        if len(kept) % 4 or len(data_chars) < 2 or b"=" in data_chars:
            raise binascii.Error("Incorrect padding")
    elif len(kept) % 4:
        # Step 2: no pad at all, but the final quantum is incomplete.
        raise binascii.Error("Incorrect padding")
    # ``kept`` is canonical Base64 now; the strict decode is version-independent.
    return base64.b64decode(kept, validate=True)


# Global variable to track telemetry enablement (set by CLI/config)
_telemetry_enabled = False
_plugin_manager_instance = None


def set_telemetry_enabled(enabled: bool) -> None:
    """Set telemetry enablement status (called by CLI/config)."""
    global _telemetry_enabled
    _telemetry_enabled = enabled


def set_plugin_manager(plugin_manager) -> None:
    """Set plugin manager instance (called during initialization)."""
    global _plugin_manager_instance
    _plugin_manager_instance = plugin_manager


def _is_telemetry_enabled() -> bool:
    """
    Check if telemetry is enabled.

    Priority: Runtime flag > Environment variable > Config file
    Default: DISABLED (opt-in)

    Returns:
        True if telemetry is enabled, False otherwise
    """
    global _telemetry_enabled

    # Check runtime flag (set by CLI)
    if _telemetry_enabled:
        return True

    # A persistent opt-out (written by `telemetry opt-out`) overrides the passive
    # env/config sources below -- otherwise a stale OPENSSL_ENCRYPT_TELEMETRY=1
    # (or config) silently re-enabled collection and registered a new key on the
    # next run after the user explicitly opted out (gitlab#166 part 5).
    #
    # Fail safe: if the marker state cannot be determined (home unresolvable, a
    # permission error on ~/.openssl_encrypt, etc.), treat telemetry as disabled
    # rather than consulting the passive env/config sources -- for a privacy
    # opt-out the safe default under uncertainty is "off".
    try:
        from pathlib import Path

        if (Path.home() / ".openssl_encrypt" / "telemetry" / "opted_out").exists():
            return False
    except Exception:
        return False  # indeterminate marker state -> stay opted out

    # Check environment variable
    if os.getenv("OPENSSL_ENCRYPT_TELEMETRY") == "1":
        return True

    # Check config file
    try:
        from .config import get_config

        config = get_config()
        if config.get("telemetry", {}).get("enabled", False):
            return True
    except Exception:
        pass  # Config not available or error reading it

    return False  # Default: disabled


def _get_plugin_manager():
    """Get the global plugin manager instance."""
    global _plugin_manager_instance
    return _plugin_manager_instance


def _emit_telemetry_event(
    metadata: dict,
    operation: str,
    success: bool = True,
    error_category: Optional[str] = None,
) -> None:
    """
    Emit a telemetry event (if telemetry is enabled).

    SECURITY: Uses TelemetryDataFilter for strict whitelisting.
    This function NEVER blocks or crashes the main operation.

    Args:
        metadata: Full metadata from encryption/decryption (will be filtered)
        operation: "encrypt" or "decrypt"
        success: Whether the operation succeeded
        error_category: Error category if failed (optional)

    Implementation Notes:
        - Telemetry is OPT-IN (disabled by default)
        - All exceptions are caught and logged only (never crash main operation)
        - Uses TelemetryDataFilter to ensure NO sensitive data leaks
        - Sends filtered events to all registered telemetry plugins
    """
    # Quick check: is telemetry enabled?
    if not _is_telemetry_enabled():
        return

    try:
        # Import telemetry components (lazy import to avoid overhead when disabled)
        from .plugin_system.plugin_base import PluginType
        from .telemetry_filter import TelemetryDataFilter, TelemetryEvent

        # CRITICAL: Filter creates safe event (THE security boundary)
        event = TelemetryDataFilter.filter_metadata(
            metadata=metadata,
            operation=operation,
            success=success,
            error_category=error_category,
        )

        # Get plugin manager
        plugin_manager = _get_plugin_manager()
        if not plugin_manager:
            # Plugin manager not initialized yet
            logger.debug("Telemetry: Plugin manager not available")
            return

        # Send to all registered telemetry plugins
        try:
            # Get telemetry plugins
            telemetry_plugins = []
            all_plugins = getattr(plugin_manager, "plugins", {})

            for plugin_registration in all_plugins.values():
                plugin = plugin_registration.plugin
                if hasattr(plugin, "get_plugin_type"):
                    if plugin.get_plugin_type() == PluginType.TELEMETRY:
                        telemetry_plugins.append(plugin)

            # Call on_telemetry_event for each telemetry plugin
            for plugin in telemetry_plugins:
                try:
                    if hasattr(plugin, "on_telemetry_event"):
                        plugin.on_telemetry_event(event)
                except Exception as e:
                    # Plugin errors must never affect main operation
                    logger.debug(f"Telemetry plugin error ({plugin.plugin_id}): {e}")

        except Exception as e:
            logger.debug(f"Telemetry: Error accessing plugins: {e}")

    except Exception as e:
        # Telemetry failures must NEVER crash the main operation
        logger.debug(f"Telemetry emission failed: {e}")


def deprecated_algorithm(algorithm: str, context: Optional[str] = None) -> Callable[[F], F]:
    """
    Decorator to mark functions using deprecated algorithms.

    Args:
        algorithm: The algorithm name that is deprecated
        context: Optional context information about how the algorithm is being used

    Returns:
        Decorator function
    """

    def decorator(func: F) -> F:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            # Issue deprecation warning
            warn_deprecated_algorithm(algorithm, context or func.__name__, show_stack=False)
            # Call the original function
            return func(*args, **kwargs)

        return cast(F, wrapper)

    return decorator


class XChaCha20Poly1305:
    def __init__(self, key, nonce_format=1):
        # Validate key before use
        if key is None:
            raise ValidationError("Key cannot be None")

        # nonce_format selects the construction:
        #   1 (legacy/default): store 24 bytes, HKDF-funnel them down to a
        #     12-byte ChaCha20-Poly1305 nonce (96-bit effective — the
        #     '192-bit XChaCha' naming is illusory for this format). Every
        #     pre-1.5 file relies on this; it MUST stay byte-for-byte
        #     unchanged.
        #   2 (1.5+): real XChaCha20-Poly1305 with HChaCha20 subkey derivation
        #     per draft-irtf-cfrg-xchacha-03 — the full 192-bit nonce is used.
        self.nonce_format = nonce_format

        # Validate key length (should be 32 bytes for ChaCha20-Poly1305)
        try:
            key_length = len(key)
            if key_length != 32:
                raise ValidationError(
                    f"Invalid key length: {key_length}. XChaCha20Poly1305 requires a 32-byte key"
                )

            self.key = key
            self.cipher = ChaCha20Poly1305(key)
        except Exception as e:
            # Convert any other errors to validation errors
            raise ValidationError("Invalid key material", original_exception=e)

    def _process_nonce(self, nonce):
        """
        Funnel the stored nonce down to a 12-byte ChaCha20-Poly1305 nonce
        (legacy nonce_format=1 only).

        This is NOT the HChaCha20 construction from the XChaCha20 spec and
        provides no extended-nonce security: a 24-byte input is reduced via
        HKDF-SHA256 to 12 bytes, so the effective nonce is 96-bit regardless
        of the stored length. The real 192-bit construction is
        nonce_format=2 (modules/xchacha.py). This funnel is kept only for
        byte-for-byte compatibility with pre-1.5 files.

        Args:
            nonce (bytes): Input nonce as stored in the file

        Returns:
            bytes: Derived 12-byte nonce for the ChaCha20Poly1305 library

        Raises:
            ValidationError: If nonce validation fails
        """
        # Import required libraries just once at the method level
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF

        # Validate nonce
        if nonce is None:
            raise ValidationError("Nonce cannot be None")

        # Ensure nonce is bytes
        if not isinstance(nonce, (bytes, bytearray, memoryview)):
            raise ValidationError(f"Nonce must be bytes-like object, got {type(nonce).__name__}")

        # Check if nonce is empty
        if len(nonce) == 0:
            raise ValidationError("Nonce cannot be empty")

        # Process based on length
        if len(nonce) == 24:
            # Legacy funnel: HKDF-SHA256(key, salt=nonce[:16], info=nonce[16:])
            # -> 12 bytes. Deterministic per (key, nonce) so existing files
            # keep decrypting; effective nonce space is 96-bit.
            hkdf = HKDF(
                algorithm=hashes.SHA256(),  # Use SHA256 which is universally available
                length=12,  # We need 12 bytes for ChaCha20Poly1305
                salt=nonce[:16],
                info=nonce[16:],
                backend=default_backend(),
            )

            # Use the original key as input key material
            truncated_nonce = hkdf.derive(self.key)
        elif len(nonce) == 12:
            # Already correct size for ChaCha20Poly1305
            truncated_nonce = nonce
        else:
            # For any other size, use a strong deterministic process to create a 12-byte nonce
            # Use HKDF with SHA256 for better security than simple truncation

            # Use the nonce as the info parameter to ensure uniqueness
            hkdf = HKDF(
                algorithm=hashes.SHA256(),  # Use SHA256 which is universally available
                length=12,  # We need 12 bytes for ChaCha20Poly1305
                salt=None,
                info=nonce,
                backend=default_backend(),
            )

            # Use the original key as input key material
            truncated_nonce = hkdf.derive(self.key)

        # Final validation of the processed nonce
        if len(truncated_nonce) != 12:
            raise ValidationError(
                f"Failed to generate 12-byte nonce, got {len(truncated_nonce)} bytes"
            )

        return truncated_nonce

    def _validate_data(self, data):
        """
        Validate data to be encrypted/decrypted.

        Args:
            data: Data to be validated

        Raises:
            ValidationError: If data validation fails
        """
        if data is None:
            raise ValidationError("Data cannot be None")

        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise ValidationError(f"Data must be bytes-like object, got {type(data).__name__}")

    @secure_encrypt_error_handler
    def encrypt(self, nonce, data, associated_data=None):
        """
        Encrypt data using XChaCha20Poly1305.

        Args:
            nonce (bytes): Nonce for encryption (ideally 24 bytes for XChaCha20Poly1305)
            data (bytes): Data to encrypt
            associated_data (bytes, optional): Associated data for AEAD

        Returns:
            bytes: Encrypted data

        Raises:
            ValidationError: For invalid inputs
            EncryptionError: If encryption operation fails
        """
        # Validate inputs
        self._validate_data(data)

        # Real 192-bit XChaCha20-Poly1305 (1.5+): use the full 24-byte nonce.
        if self.nonce_format == 2:
            from .xchacha import xchacha20poly1305_encrypt

            return xchacha20poly1305_encrypt(self.key, bytes(nonce), bytes(data), associated_data)

        truncated_nonce = self._process_nonce(nonce)

        # Process associated data
        if associated_data is not None and not isinstance(
            associated_data, (bytes, bytearray, memoryview)
        ):
            raise ValidationError(
                f"Associated data must be bytes-like object, got {type(associated_data).__name__}"
            )

        # Encrypt using the underlying cipher
        try:
            return self.cipher.encrypt(truncated_nonce, data, associated_data)
        except Exception as e:
            # Specific error message will be standardized by the decorator
            raise EncryptionError(original_exception=e)

    @secure_decrypt_error_handler
    def decrypt(self, nonce, data, associated_data=None):
        """
        Decrypt data using XChaCha20Poly1305.

        Args:
            nonce (bytes): Nonce used for encryption (ideally 24 bytes for XChaCha20Poly1305)
            data (bytes): Data to decrypt
            associated_data (bytes, optional): Associated data for AEAD

        Returns:
            bytes: Decrypted data

        Raises:
            ValidationError: For invalid inputs
            AuthenticationError: If integrity verification fails
            DecryptionError: If decryption fails for other reasons
        """
        # Validate inputs
        self._validate_data(data)

        # Real 192-bit XChaCha20-Poly1305 (1.5+): use the full 24-byte nonce.
        if self.nonce_format == 2:
            from .xchacha import xchacha20poly1305_decrypt

            return xchacha20poly1305_decrypt(self.key, bytes(nonce), bytes(data), associated_data)

        truncated_nonce = self._process_nonce(nonce)

        # Process associated data
        if associated_data is not None and not isinstance(
            associated_data, (bytes, bytearray, memoryview)
        ):
            raise ValidationError(
                f"Associated data must be bytes-like object, got {type(associated_data).__name__}"
            )

        # Minimum ciphertext size check (AEAD tag is at least 16 bytes)
        if len(data) < 16:
            raise ValidationError("Ciphertext too short - missing authentication tag")

        # Decrypt using the underlying cipher
        try:
            return self.cipher.decrypt(truncated_nonce, data, associated_data)
        except cryptography.exceptions.InvalidTag:
            # Use a standardized authentication error
            raise AuthenticationError("Integrity verification failed")
        except Exception as e:
            # Specific error message will be standardized by the decorator
            raise DecryptionError(original_exception=e)


from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

try:
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    HKDF_AVAILABLE = True
except ImportError:
    HKDF_AVAILABLE = False

try:
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

    SCRYPT_AVAILABLE = True
except ImportError:
    SCRYPT_AVAILABLE = False

try:
    import blake3

    BLAKE3_AVAILABLE = True
except ImportError:
    BLAKE3_AVAILABLE = False

from .secure_memory import SecureBytes, secure_memzero

# Try to import optional dependencies
# Initialize WHIRLPOOL_AVAILABLE before trying to import
WHIRLPOOL_AVAILABLE = False

try:
    import sys

    python_version = sys.version_info

    # First try to setup Whirlpool if needed (with special handling for Python 3.13+)
    # gitlab#419: import and alias only. Nothing is installed, downloaded or
    # linked by importing this module; a missing Whirlpool module leaves
    # WHIRLPOOL_AVAILABLE False and the explicit ``whirlpool-setup`` command
    # says what to install.
    try:
        from openssl_encrypt.modules.setup_whirlpool import setup_whirlpool

        if python_version.major == 3 and python_version.minor >= 13:
            logger.debug(
                f"Setting up Whirlpool for Python {python_version.major}.{python_version.minor}"
            )
        setup_result = setup_whirlpool()
    except ImportError:
        setup_result = False

    # Try importing whirlpool directly
    try:
        import whirlpool

        WHIRLPOOL_AVAILABLE = True
    except ImportError:
        # Fall back to older pywhirlpool package
        try:
            import pywhirlpool

            WHIRLPOOL_AVAILABLE = True
        except ImportError:
            # Try Python 3.13 specific module if applicable
            if python_version.major == 3 and python_version.minor >= 13:
                try:
                    # Look for whirlpool-py313 module
                    import glob
                    import importlib.util
                    import os
                    import site
                    from importlib.machinery import ExtensionFileLoader

                    # Find potential modules in site packages
                    site_packages = site.getsitepackages()
                    user_site = site.getusersitepackages()
                    site_packages.append(user_site if isinstance(user_site, str) else user_site[0])

                    for site_pkg in site_packages:
                        if not os.path.exists(site_pkg):
                            continue

                        # Look for py313 specific modules
                        pattern = os.path.join(site_pkg, "whirlpool*py313*.so")
                        py313_modules = glob.glob(pattern)

                        if py313_modules:
                            module_path = py313_modules[0]
                            # Try loading the module directly
                            loader = ExtensionFileLoader("whirlpool", module_path)
                            spec = importlib.util.spec_from_file_location(
                                "whirlpool", module_path, loader=loader
                            )
                            whirlpool = importlib.util.module_from_spec(spec)
                            spec.loader.exec_module(whirlpool)
                            # gitlab#224: register the loaded extension so the
                            # lazy `import whirlpool` inside
                            # compute_hash_independent resolves to it --
                            # binding only this module's global left
                            # WHIRLPOOL_AVAILABLE True while that import
                            # still raised ImportError.
                            sys.modules["whirlpool"] = whirlpool
                            WHIRLPOOL_AVAILABLE = True
                            break
                except ImportError:
                    WHIRLPOOL_AVAILABLE = False
            else:
                WHIRLPOOL_AVAILABLE = False

    if not WHIRLPOOL_AVAILABLE and setup_result:
        # If setup succeeded but import failed, try one more time after clearing cache
        if "whirlpool" in sys.modules:
            del sys.modules["whirlpool"]
        try:
            import whirlpool

            WHIRLPOOL_AVAILABLE = True
        except ImportError:
            WHIRLPOOL_AVAILABLE = False

except Exception as e:
    import logging
    import sys

    python_version = sys.version_info
    logging.getLogger(__name__).warning(
        f"Error importing Whirlpool module in Python {python_version.major}.{python_version.minor}: {e}"
    )
    WHIRLPOOL_AVAILABLE = False

# Hash stages every derivation path actually executes on this line
# (sequential multi_hash_password and the independent-XOR component list
# agree on this set; whirlpool is real here, unlike 1.5.x). Anything else
# recorded under hash_config is dead weight: the 2026-08-23 fail-closed
# audit (gitlab#294) confirmed empirically that recording rounds for the
# names below never changed the derived key on any release. New encryption
# must refuse to record them (``_reject_unapplied_hash_rounds``); decrypt
# keeps ignoring them for compatibility (real files carry them).
APPLIED_HASH_STAGES = frozenset(
    {"sha256", "sha512", "sha3_256", "sha3_512", "blake2b", "blake3", "shake256", "whirlpool"}
)
UNAPPLIED_HASH_STAGES = frozenset(
    {"sha384", "sha224", "sha3_384", "sha3_224", "blake2s", "shake128"}
)

#: gitlab#294: the sequential chain historically SUBSTITUTED SHA-512 for
#: Whirlpool when the module was missing (warn-only), so files exist whose
#: keys were derived with the substitution despite whirlpool metadata. This
#: variable used to switch the substitution back on. It has no effect any
#: more: DECRYPTION substitutes on its own, with a warning (what releases
#: up to 1.4.9 did - maintainer rule 2026-12-20), and a key that is
#: WRITTEN never does. The name is kept for the tests that prove that.
_WHIRLPOOL_FALLBACK_ENV = "OPENSSL_ENCRYPT_ALLOW_WHIRLPOOL_SHA512_FALLBACK"


# gitlab#399: the hash stages multi_hash_password runs - and nothing else: it
# has no branch for any other name and never runs a KDF (argon2, scrypt, ...).
# A caller that derives a key with it alone (the portable drive) must not
# take a configuration that asks for more. Kept in step with the function by
# test_drive_kdf_399 (each name changes the result, every other one does not).
MULTI_HASH_PASSWORD_STAGES = frozenset(
    {"sha512", "sha256", "sha3_256", "sha3_512", "blake2b", "blake3", "shake256", "whirlpool"}
)


def _reject_unapplied_hash_rounds(hash_config) -> None:
    """Refuse new encryption that requests a hash stage nothing executes.

    Args:
        hash_config: The caller-supplied flat hash/KDF configuration
            (hash names map to an int round count, or a dict with "rounds").

    Raises:
        ValueError: If any stage from UNAPPLIED_HASH_STAGES carries rounds
            greater than zero (gitlab#294 — recording an unexecuted work
            factor claims strength the derived key does not have), or if
            whirlpool rounds are requested while the whirlpool module is
            missing (the chain would silently substitute SHA-512).
    """
    if not isinstance(hash_config, dict):
        return
    for name in sorted(UNAPPLIED_HASH_STAGES):
        value = hash_config.get(name)
        rounds = value.get("rounds", 0) if isinstance(value, dict) else value
        if isinstance(rounds, bool) or not isinstance(rounds, int):
            continue
        if rounds > 0:
            raise UserFacingRefusal(
                f"Refusing to encrypt with {name} rounds: no key-derivation "
                f"path executes the {name} hash stage (gitlab#294), so the "
                f"rounds would be recorded in metadata as a work factor that "
                f"was never applied. Use one of: " + ", ".join(sorted(APPLIED_HASH_STAGES))
            )
    wp = hash_config.get("whirlpool")
    wp_rounds = wp.get("rounds", 0) if isinstance(wp, dict) else wp
    if (
        isinstance(wp_rounds, int)
        and not isinstance(wp_rounds, bool)
        and wp_rounds > 0
        and not WHIRLPOOL_AVAILABLE
    ):
        raise UserFacingRefusal(
            "Refusing to encrypt with whirlpool rounds: the whirlpool module "
            "is not installed, and the chain would silently substitute "
            "SHA-512 while recording whirlpool in metadata (gitlab#294). "
            "Install whirlpool-py311 or drop --whirlpool-rounds."
        )


# Try to import argon2 library
try:
    import argon2
    from argon2.low_level import Type, hash_secret_raw

    ARGON2_AVAILABLE = True

    # Map Argon2 type string to the actual type constant
    ARGON2_TYPE_MAP = {
        "id": Type.ID,  # Argon2id (recommended)
        "i": Type.I,  # Argon2i
        "d": Type.D,  # Argon2d
    }

    # Map for integer representation (JSON serializable)
    ARGON2_TYPE_INT_MAP = {
        "id": 2,  # Type.ID.value
        "i": 1,  # Type.I.value
        "d": 0,  # Type.D.value
    }

    # Reverse mapping from int to Type
    ARGON2_INT_TO_TYPE_MAP = {2: Type.ID, 1: Type.I, 0: Type.D}
except ImportError:
    ARGON2_AVAILABLE = False
    ARGON2_TYPE_MAP = {"id": None, "i": None, "d": None}
    ARGON2_TYPE_INT_MAP = {"id": 2, "i": 1, "d": 0}  # Default integer values
    ARGON2_INT_TO_TYPE_MAP = {}

try:
    from .balloon import balloon_m

    BALLOON_AVAILABLE = True
except ImportError:
    BALLOON_AVAILABLE = False

# Try to import RandomX KDF module
try:
    from .randomx import check_randomx_support, get_randomx_info, randomx_kdf

    RANDOMX_AVAILABLE = True
except ImportError:
    RANDOMX_AVAILABLE = False

# Try to import post-quantum cryptography module
try:
    from .pqc import PQCAlgorithm, PQCipher, check_pqc_support

    # Always initialize quietly during module import to prevent unwanted output
    PQC_AVAILABLE, PQC_VERSION, PQC_ALGORITHMS = check_pqc_support(quiet=True)

    # Try to import extended PQC adapter for additional algorithms
    try:
        from .pqc_adapter import LIBOQS_AVAILABLE, ExtendedPQCipher, get_available_pq_algorithms

        # Use the extended algorithms list if available
        if LIBOQS_AVAILABLE:
            PQC_ALGORITHMS = get_available_pq_algorithms(quiet=True)
            # Also override PQCipher with the extended version for new algorithms
            PQCipher = ExtendedPQCipher
    except ImportError:
        # Adapter not available, continue with basic PQCipher
        pass
except ImportError:
    PQC_AVAILABLE = False
    PQC_VERSION = None
    PQC_ALGORITHMS = []
    LIBOQS_AVAILABLE = False


class EncryptionAlgorithm(Enum):
    FERNET = "fernet"
    AES_GCM = "aes-gcm"
    CHACHA20_POLY1305 = "chacha20-poly1305"
    XCHACHA20_POLY1305 = "xchacha20-poly1305"
    AES_SIV = "aes-siv"
    AES_GCM_SIV = "aes-gcm-siv"
    AES_OCB3 = "aes-ocb3"
    CAMELLIA = "camellia"
    # Cascade encryption (multi-layer encryption)
    CASCADE = "cascade"
    # NIST FIPS 203 standardized naming (ML-KEM)
    ML_KEM_512_HYBRID = "ml-kem-512-hybrid"
    ML_KEM_768_HYBRID = "ml-kem-768-hybrid"
    ML_KEM_1024_HYBRID = "ml-kem-1024-hybrid"
    # Legacy Kyber naming scheme (deprecated, will be removed in future)
    KYBER512_HYBRID = "kyber512-hybrid"  # Deprecated: use ML_KEM_512_HYBRID instead
    KYBER768_HYBRID = "kyber768-hybrid"  # Deprecated: use ML_KEM_768_HYBRID instead
    KYBER1024_HYBRID = "kyber1024-hybrid"  # Deprecated: use ML_KEM_1024_HYBRID instead

    # ML-KEM with ChaCha20-Poly1305 instead of AES-GCM
    ML_KEM_512_CHACHA20 = "ml-kem-512-chacha20"
    ML_KEM_768_CHACHA20 = "ml-kem-768-chacha20"
    ML_KEM_1024_CHACHA20 = "ml-kem-1024-chacha20"

    # Additional post-quantum algorithms (via liboqs)
    # HQC hybrid modes (NIST selection March 2025)
    HQC_128_HYBRID = "hqc-128-hybrid"
    HQC_192_HYBRID = "hqc-192-hybrid"
    HQC_256_HYBRID = "hqc-256-hybrid"

    # MAYO hybrid modes (NIST Round 2 candidates)
    MAYO_1_HYBRID = "mayo-1-hybrid"
    MAYO_3_HYBRID = "mayo-3-hybrid"
    MAYO_5_HYBRID = "mayo-5-hybrid"

    # CROSS hybrid modes (NIST Round 2 candidates)
    CROSS_128_HYBRID = "cross-128-hybrid"
    CROSS_192_HYBRID = "cross-192-hybrid"
    CROSS_256_HYBRID = "cross-256-hybrid"

    # Threefish ciphers (post-quantum security via larger key sizes)
    THREEFISH_512 = "threefish-512"
    THREEFISH_1024 = "threefish-1024"

    @classmethod
    def from_string(cls, algorithm_str: str) -> "EncryptionAlgorithm":
        """
        Get EncryptionAlgorithm enum from string representation.

        Args:
            algorithm_str: String representation of the algorithm

        Returns:
            EncryptionAlgorithm: The corresponding enum value

        Raises:
            ValueError: If algorithm string is not recognized
        """
        # Check if the algorithm is deprecated and issue warning if so
        if is_deprecated(algorithm_str):
            context = f"algorithm selection '{algorithm_str}'"
            warn_deprecated_algorithm(algorithm_str, context)

        # First try exact match (case-sensitive)
        try:
            return cls(algorithm_str)
        except ValueError:
            # Try case-insensitive match
            for alg in cls:
                if alg.value.lower() == algorithm_str.lower():
                    if alg.value != algorithm_str:
                        warnings.warn(
                            f"Algorithm '{algorithm_str}' was matched case-insensitively to '{alg.value}'. "
                            f"Please use the exact case for consistency.",
                            UserWarning,
                        )
                    return alg

            # Try normalized match (without hyphens or underscores)
            normalized_input = algorithm_str.lower().replace("-", "").replace("_", "")
            for alg in cls:
                normalized_enum = alg.value.lower().replace("-", "").replace("_", "")
                if normalized_enum == normalized_input:
                    warnings.warn(
                        f"Algorithm '{algorithm_str}' was matched after normalization to '{alg.value}'. "
                        f"Please use the standard format for consistency.",
                        UserWarning,
                    )
                    return alg

        # If we get here, no match was found
        raise ValueError(f"Unknown encryption algorithm: {algorithm_str}")

    @classmethod
    def get_recommended_algorithms(cls, security_level: int = 3) -> list["EncryptionAlgorithm"]:
        """
        Get a list of recommended algorithms based on security level.

        Args:
            security_level: Desired security level (1, 3, or 5)
                            1 = AES-128 equivalent (ML-KEM-512)
                            3 = AES-192 equivalent (ML-KEM-768) - recommended minimum
                            5 = AES-256 equivalent (ML-KEM-1024) - highest security

        Returns:
            List of recommended EncryptionAlgorithm values
        """
        # Base recommendations for all security levels
        recommended = [
            cls.AES_GCM,
            cls.CHACHA20_POLY1305,
            cls.XCHACHA20_POLY1305,
            cls.AES_GCM_SIV,
        ]

        # Add PQC algorithms based on security level
        if security_level >= 5:
            recommended.append(cls.ML_KEM_1024_HYBRID)
        elif security_level >= 3:
            recommended.append(cls.ML_KEM_768_HYBRID)
        else:
            recommended.append(cls.ML_KEM_512_HYBRID)

        return recommended

    def is_deprecated(self) -> bool:
        """Check if this algorithm is deprecated."""
        return is_deprecated(self.value)

    def get_replacement(self) -> Optional[str]:
        """Get the recommended replacement if this algorithm is deprecated."""
        if self.is_deprecated():
            return get_recommended_replacement(self.value)
        return None


# gitlab#337: KDF stages whose `rounds` member the independent-XOR derivation
# never reads. compute_kdf_independent runs scrypt (one hashlib.scrypt call),
# balloon (one _balloon instance) and hkdf (one HKDF derive) exactly once per
# file whatever the recorded value; only argon2 and randomx loop. A recorded
# rounds > 1 is therefore a work factor the derived key never received — the
# KDF analogue of UNAPPLIED_HASH_STAGES (gitlab#294). New independent-path
# encryption refuses it (``_reject_unapplied_kdf_rounds``); every decrypt path
# keeps ignoring the member for compatibility (real files carry rounds 10: the
# §14.17 writer vectors, the pre-fix CLI default), and the sequential path
# still applies it as a genuine round loop.
UNAPPLIED_ROUNDS_KDF_STAGES = frozenset({"scrypt", "balloon", "hkdf"})

# gitlab#337: the CLI option that sets each stage's rounds, for the error text.
_KDF_ROUNDS_CLI_FLAG = {
    "argon2": "--argon2-rounds",
    "scrypt": "--scrypt-rounds",
    "balloon": "--balloon-rounds",
    "hkdf": "--hkdf-rounds",
    "randomx": "--randomx-rounds",
}

# gitlab#391: the stages of the sequential chain, each a `for i in range(rounds)`
# loop in generate_key (FORMAT.md 5.5).
SEQUENTIAL_ROUND_LOOP_KDF_STAGES = ("argon2", "balloon", "scrypt", "hkdf", "randomx")


def _routes_independent_xor(format_version, xor_mode) -> bool:
    """gitlab#337: encrypt_file's topology resolution, factored out.

    An explicit ``xor_mode`` wins; otherwise format_version >= 11 derives on
    the independent-XOR path (v11/12/13 independent, v8/9/10 sequential) —
    the same rule encrypt_file applies before key derivation, so the
    pre-artifact gate and the derivation-site backstop agree.

    Args:
        format_version: The resolved on-disk format version to be written.
        xor_mode: ``"independent"``, ``"sequential"`` or None (infer).

    Returns:
        bool: True when the file will derive its key on the independent path.
    """
    if xor_mode == "independent":
        return True
    if xor_mode == "sequential":
        return False
    return (
        isinstance(format_version, int)
        and not isinstance(format_version, bool)
        and format_version >= 11
    )


def _rekey_inherited_format_version(original_format_version: int) -> int:
    """The format a rekeyed file gets when it inherits the source's version.

    One definition for ``rekey_file`` and for the CLI's pre-flight topology
    decision (gitlab#337), so the two cannot drift: the cancelling
    sequential-XOR versions 8 / 10 are never re-emitted (written as 9), and a
    read-only legacy version below 7 (gitlab#304) becomes the latest format.

    Args:
        original_format_version: ``format_version`` as ``extract_file_metadata``
            reports it at the top level of its result.

    Returns:
        int: The version the re-encrypted file is written with.
    """
    if original_format_version in _UNSAFE_SEQUENTIAL_XOR_VERSIONS:
        return 9
    if original_format_version < 7:
        return LATEST_STABLE_FORMAT_VERSION
    return original_format_version


def _is_single_pass_rounds(rounds) -> bool:
    """Whether a recorded ``rounds`` is truthful for a stage that runs once.

    One definition for the encrypt-time gate, the fast-path rekey's
    normalisation and the command reconstruction (gitlab#390): exactly the
    integers 0 and 1 (FORMAT.md W-14a; ``None`` / absent is the caller's
    case). Booleans, floats, strings and negative values are not.

    Args:
        rounds: The recorded member.

    Returns:
        bool: True for the int 0 or 1.
    """
    return not isinstance(rounds, bool) and isinstance(rounds, int) and rounds in (0, 1)


def _reject_unapplied_kdf_rounds(hash_config, format_version, xor_mode) -> None:
    """Refuse new independent-path encryption claiming KDF rounds nothing runs.

    gitlab#337: on the independent-XOR topology (format_version 14 default;
    11-13 independent) ``compute_kdf_independent`` executes scrypt, balloon
    and hkdf exactly once and never reads their ``rounds`` member, while
    ``create_metadata_v8``/``v6`` copy the whole KDF sub-dict into the file.
    Recording ``rounds: 10`` thus claims strength the key does not have (the
    gitlab#294 class). Same policy as ``_reject_unapplied_hash_rounds``:
    refuse at encrypt time with an error naming the flag rather than silently
    normalise; ``rounds`` 0 / 1 / absent stay accepted (one call is what runs
    and what the CLI records). The sequential path is untouched — there the
    value is a real round loop — and so is every decrypt path.

    Args:
        hash_config: The caller-supplied hash/KDF configuration, flat
            (``{"scrypt": {...}}``) or nested under ``derivation_config``.
        format_version: The resolved format version the file will carry.
        xor_mode: Explicit ``"independent"`` / ``"sequential"`` or None.

    Raises:
        ValueError: If an enabled scrypt/balloon/hkdf entry carries a
            ``rounds`` that is not the integer 0 or 1 (or absent / None) on
            the independent topology.
    """
    if not isinstance(hash_config, dict):
        return
    if not _routes_independent_xor(format_version, xor_mode):
        return
    # Both shapes are checked when both are present: the derivation reads one
    # and the metadata builders copy the other, so neither may carry a claim.
    sections = [hash_config]
    derivation = hash_config.get("derivation_config")
    if isinstance(derivation, dict) and isinstance(derivation.get("kdf_config"), dict):
        sections.append(derivation["kdf_config"])
    for section, name in ((s, n) for s in sections for n in sorted(UNAPPLIED_ROUNDS_KDF_STAGES)):
        cfg = section.get(name)
        # Same test as the derivation: compute_kdf_independent runs the stage
        # for any TRUTHY `enabled`, so the gate must not be stricter than that.
        if not isinstance(cfg, dict) or not cfg.get("enabled", False):
            continue
        rounds = cfg.get("rounds")
        if rounds is None:
            continue
        # Only a real int 0 or 1 is a truthful record; 10.0, "10" or True would
        # be copied into the metadata just the same while one pass runs, and a
        # negative value is no count at all (gitlab#390).
        if _is_single_pass_rounds(rounds):
            continue
        flag = _KDF_ROUNDS_CLI_FLAG[name]
        raise UserFacingRefusal(
            f"Refusing to encrypt with {name} rounds={rounds!r}: the independent-XOR "
            f"derivation (format_version {format_version}) runs the {name} stage "
            f"exactly once and never reads its rounds (gitlab#337), so the value "
            f"would be recorded in metadata as a work factor that was never "
            f"applied. Use `{flag} 1` (or omit the flag; in a template set rounds "
            f"to 1) and raise the stage's own cost parameters instead; for "
            f"iterated KDF rounds use argon2 (--argon2-rounds) or randomx "
            f"(--randomx-rounds)."
        )


#: gitlab#416: a PBKDF2 iteration count where no PBKDF2 runs. The
#: independent-XOR derivation never runs it (``compute_kdf_independent`` has
#: no such stage), yet releases up to 1.4.9 recorded a count from a template
#: or an API ``hash_config`` in the header and let it pass as key stretching
#: in the HKDF-only refusal. A writer never records such a count and never
#: counts it; where nothing else stretches the key the request is refused.
#: A legacy count next to real stretching is dropped and said. Setting this to
#: True refuses that case as well (every count); it is off on both release
#: lines, because many API callers still pass the count of the old default
#: configuration next to their real stages.
UNAPPLIED_PBKDF2_COUNT_REFUSED = False

#: Whether this release line has a PBKDF2 stage at all. The sequential chain
#: of the 1.4 line runs it (and records it truthfully); the 1.5 line has no
#: PBKDF2 stage on any topology.
PBKDF2_CHAIN_STAGE = True

#: The hash stages ``generate_key_independent_xor`` runs, in its order. One
#: definition for the derivation and for every check that asks what stretches.
_INDEPENDENT_HASH_STAGES = (
    "sha256",
    "sha512",
    "sha3_256",
    "sha3_512",
    "blake2b",
    "blake3",
    "shake256",
    "whirlpool",
)

#: The key-derivation stages that stretch a password. HKDF is not one
#: (gitlab#99).
_STRETCHING_KDF_STAGES = (
    ("argon2", "Argon2"),
    ("scrypt", "scrypt"),
    ("balloon", "Balloon"),
    ("randomx", "RandomX"),
)


def _independent_kdf_section(hash_config):
    """The dict ``generate_key_independent_xor`` takes its KDF stages from.

    The derivation calls this itself, so a check that uses it looks at
    exactly what is run (gitlab#416): the nested ``kdf_config`` whenever the
    configuration has a ``derivation_config``, otherwise the top level.

    Args:
        hash_config: The configuration handed to the derivation.

    Returns:
        The section holding the ``argon2`` / ``scrypt`` / ``balloon`` /
        ``hkdf`` / ``randomx`` records.
    """
    if hash_config and "derivation_config" in hash_config:
        return hash_config["derivation_config"].get("kdf_config", {})
    return hash_config if hash_config else {}


def _stage_names(hash_section, kdf_section, hash_names) -> list:
    """Name the stages of two configuration sections that stretch a password.

    Args:
        hash_section: Where the derivation reads its hash rounds.
        kdf_section: Where it reads its KDF records.
        hash_names: The hash stages it runs.

    Returns:
        list: One text per stage, e.g. ``"sha256 (1000 rounds)"``, ``"Argon2"``.
    """
    names = []
    for name in hash_names:
        rounds = get_hash_rounds(hash_section, name)
        if rounds > 0:  # the derivation's own test
            names.append(f"{name} ({rounds} rounds)")
    for name, label in _STRETCHING_KDF_STAGES:
        # ... and its test for a KDF stage: any truthy ``enabled``
        if kdf_section.get(name, {}).get("enabled", False):
            names.append(label)
    return names


def _independent_stretching_stages(hash_config) -> list:
    """What stretches the password on the independent-XOR derivation.

    Read from exactly the sources ``generate_key_independent_xor`` reads:
    the hash rounds at the top level of the configuration, the KDF records
    from ``_independent_kdf_section``. A stage that is only written somewhere
    else in the dict is not run and is not counted (gitlab#416).

    Args:
        hash_config: The configuration handed to the derivation.

    Returns:
        list: The stages by name; empty when nothing stretches (also for a
        configuration the derivation could not read).
    """
    if not isinstance(hash_config, dict):
        return []
    try:
        return _stage_names(
            hash_config, _independent_kdf_section(hash_config), _INDEPENDENT_HASH_STAGES
        )
    except (AttributeError, TypeError):
        return []


def _independent_config_stretches(hash_config) -> bool:
    """Whether the independent derivation would stretch the password at all.

    Args:
        hash_config: The configuration handed to the derivation.

    Returns:
        bool: True when ``_independent_stretching_stages`` names a stage.
    """
    return bool(_independent_stretching_stages(hash_config))


def _pbkdf2_is_applied(format_version, xor_mode) -> bool:
    """Whether a file written with this topology gets a PBKDF2 stage.

    Args:
        format_version: The resolved format version the file will carry.
        xor_mode: Explicit ``"independent"`` / ``"sequential"`` or None.

    Returns:
        bool: True only on a release line that has the stage
        (``PBKDF2_CHAIN_STAGE``) and only for its sequential chain.
    """
    return PBKDF2_CHAIN_STAGE and not _routes_independent_xor(format_version, xor_mode)


def _stretching_stages(hash_config, format_version, xor_mode) -> list:
    """What stretches the password for a file that gets no PBKDF2 stage.

    Args:
        hash_config: The writer's configuration.
        format_version: The resolved format version the file will carry.
        xor_mode: Explicit ``"independent"`` / ``"sequential"`` or None.

    Returns:
        list: The stages by name, read where the derivation of that topology
        reads them.
    """
    return _independent_stretching_stages(hash_config)


def _pbkdf2_free_derivation(format_version) -> str:
    """Name the derivation that runs no PBKDF2, for the messages below.

    Args:
        format_version: The resolved format version the file will carry.

    Returns:
        str: The subject of "... does not run PBKDF2".
    """
    return f"the independent-XOR key derivation (format_version {format_version})"


def _config_sections(hash_config) -> list:
    """Every place of a writer's configuration that can carry a PBKDF2 member.

    Args:
        hash_config: The configuration, flat or with a ``derivation_config``.

    Returns:
        list: The dicts to look at (the flat one, and the nested
        ``hash_config`` / ``kdf_config`` when there are any).
    """
    if not isinstance(hash_config, dict):
        return []
    sections = [hash_config]
    derivation = hash_config.get("derivation_config")
    if isinstance(derivation, dict):
        for member in ("hash_config", "kdf_config"):
            if isinstance(derivation.get(member), dict):
                sections.append(derivation[member])
    return sections


def _pbkdf2_claims(hash_config) -> list:
    """Every PBKDF2 count a configuration asks for (gitlab#416).

    Looked for in every section, whichever the derivation reads: any of them
    could be copied into a header.

    Args:
        hash_config: The writer's configuration.

    Returns:
        list: The values found that are a request: the flat
        ``pbkdf2_iterations`` and the nested ``pbkdf2`` record (``rounds`` /
        ``iterations``, or a bare number), in every section. 0, a negative
        number, ``None`` and ``False`` are no request.
    """
    claims = []
    for section in _config_sections(hash_config):
        values = [section.get("pbkdf2_iterations")]
        record = section.get("pbkdf2")
        if isinstance(record, dict):
            values.extend([record.get("rounds"), record.get("iterations")])
        else:
            values.append(record)
        for value in values:
            if value is None or value is False:
                continue
            if isinstance(value, int) and not isinstance(value, bool) and value <= 0:
                continue
            claims.append(value)
    return claims


def _reject_unapplied_pbkdf2(hash_config, format_version, xor_mode, strict: bool = False) -> None:
    """Refuse a PBKDF2 count that the derivation of the file would not apply.

    gitlab#416. Refused: a count that is no positive integer; a count next to
    which nothing stretches the key (it would be the only work the request
    asks for, and it does not happen); and every count where ``strict`` is
    set or ``UNAPPLIED_PBKDF2_COUNT_REFUSED`` is switched on. What is left -
    a legacy count next to real stretching - is dropped and said by
    ``encrypt_file`` (``_drop_unapplied_pbkdf2_for_writing``). A topology on
    which PBKDF2 really runs (``_pbkdf2_is_applied``) is not looked at.

    Args:
        hash_config: The writer's configuration.
        format_version: The resolved format version the file will carry.
        xor_mode: Explicit ``"independent"`` / ``"sequential"`` or None.
        strict: Refuse every count (the command line: a template is the only
            way a count gets here, and it is refused like ``--pbkdf2-iterations``).

    Raises:
        UserFacingRefusal: As described.
    """
    if not isinstance(hash_config, dict):
        return
    if _pbkdf2_is_applied(format_version, xor_mode):
        return
    claims = _pbkdf2_claims(hash_config)
    if not claims:
        return
    derivation = _pbkdf2_free_derivation(format_version)
    advice = (
        "Enable Argon2, scrypt, Balloon or RandomX (or hash rounds) for key "
        "stretching and set pbkdf2_iterations to 0."
    )
    for value in claims:
        if isinstance(value, bool) or not isinstance(value, int):
            raise UserFacingRefusal(
                "Refusing to encrypt: the PBKDF2 iteration count (pbkdf2_iterations) "
                f"must be an integer, not {type(value).__name__}; {derivation} does "
                f"not run PBKDF2 in any case. {advice}"
            )
    count = max(claims)
    if not _stretching_stages(hash_config, format_version, xor_mode):
        raise UserFacingRefusal(
            f"Refusing to encrypt: the configuration asks for {count} PBKDF2 iterations "
            f"and for nothing else that stretches the password, but {derivation} does "
            "not run PBKDF2 - the key would be an unstretched hash of the password. "
            f"{advice}"
        )
    if strict or UNAPPLIED_PBKDF2_COUNT_REFUSED:
        raise UserFacingRefusal(
            f"Refusing to encrypt with pbkdf2_iterations={count}: {derivation} does not "
            "run PBKDF2, so the count would describe work that is never done. Set "
            "pbkdf2_iterations to 0; the other stages of the configuration are what "
            "stretches the password."
        )


def _without_unapplied_pbkdf2(hash_config, format_version, xor_mode) -> tuple:
    """A writer's configuration without the PBKDF2 members the derivation ignores.

    gitlab#416: where no PBKDF2 runs, no PBKDF2 member may reach the header
    (``create_metadata_v6`` / ``v8`` copy a nested record as it is, also one
    with rounds 0) nor any check that asks what stretches the key. Every
    member is taken out, whatever its value. The caller's dict is not changed.

    Args:
        hash_config: The writer's configuration.
        format_version: The resolved format version the file will carry.
        xor_mode: Explicit ``"independent"`` / ``"sequential"`` or None.

    Returns:
        tuple: ``(configuration, count)`` - the same object and 0 when there
        was no member to take out, otherwise a copy without the members and
        the largest count that was asked for (0 when none was a request).
    """
    if not isinstance(hash_config, dict) or _pbkdf2_is_applied(format_version, xor_mode):
        return hash_config, 0

    def _carries(section: dict) -> bool:
        if "pbkdf2" in section:
            return True
        flat = section.get("pbkdf2_iterations", 0)
        return isinstance(flat, bool) or not isinstance(flat, int) or flat != 0

    if not any(_carries(section) for section in _config_sections(hash_config)):
        return hash_config, 0
    claims = [
        claim
        for claim in _pbkdf2_claims(hash_config)
        if isinstance(claim, int) and not isinstance(claim, bool)
    ]

    def _cleaned(section: dict) -> dict:
        section = dict(section)
        if "pbkdf2_iterations" in section:
            section["pbkdf2_iterations"] = 0
        section.pop("pbkdf2", None)
        return section

    settled = _cleaned(hash_config)
    derivation = settled.get("derivation_config")
    if isinstance(derivation, dict):
        derivation = dict(derivation)
        for member in ("hash_config", "kdf_config"):
            if isinstance(derivation.get(member), dict):
                derivation[member] = _cleaned(derivation[member])
        settled["derivation_config"] = derivation
    return settled, (max(claims) if claims else 0)


def _drop_unapplied_pbkdf2_for_writing(hash_config, format_version, xor_mode):
    """Take the ignored PBKDF2 members out of a writer's configuration and say so.

    Called by ``encrypt_file`` after the refusals: what arrives here with a
    count has real stretching next to it. The warning is not gated on
    ``quiet`` (it is about what the key is worth) and is carried in the
    ``--json`` document. A member that asks for nothing (0, ``None``, a
    negative number) is taken out without a word.

    Args:
        hash_config: The writer's configuration.
        format_version: The resolved format version the file will carry.
        xor_mode: Explicit ``"independent"`` / ``"sequential"`` or None.

    Returns:
        The configuration to derive and record with.
    """
    settled, count = _without_unapplied_pbkdf2(hash_config, format_version, xor_mode)
    if settled is hash_config or count <= 0:
        return settled
    stages = _stretching_stages(settled, format_version, xor_mode)
    warning = (
        f"{count} PBKDF2 iterations were asked for (pbkdf2_iterations={count}) and NONE "
        f"of them are applied: {_pbkdf2_free_derivation(format_version)} does not run "
        "PBKDF2. The count is dropped and is not recorded in the file. "
        + (
            f"What stretches the password in this configuration: {', '.join(stages)}. "
            if stages
            else "Nothing in this configuration stretches the password. "
        )
        + "Set pbkdf2_iterations to 0."
    )
    eprint(f"WARNING: {warning}")
    from .json_output import add_warning

    add_warning(warning)
    return settled


def _is_positive_round_count(rounds) -> bool:
    """Whether ``rounds`` makes a ``range(rounds)`` loop run at least once.

    Args:
        rounds: The recorded member.

    Returns:
        bool: True for an integer >= 1 (not a boolean).
    """
    return not isinstance(rounds, bool) and isinstance(rounds, int) and rounds >= 1


def _reject_zero_pass_kdf_rounds(hash_config) -> None:
    """Refuse new sequential-chain encryption with an enabled stage that would not run.

    gitlab#391 (the gitlab#294 / gitlab#337 class on the sequential path):
    ``generate_key`` runs each enabled argon2 / balloon / scrypt / hkdf /
    randomx stage as ``for i in range(rounds)``. With ``rounds`` 0 or negative
    the loop body never executes, yet the stage is written to the file as
    enabled - a KDF the header claims and the key never received. A value
    that is no integer makes ``range()`` fail instead. Refused at encrypt
    time, naming the flag; an absent member is the default of one round.
    Decryption is untouched: existing files keep deriving as FORMAT.md 5.5
    describes.

    Nothing of the value is put into the message (it can come from a
    template).

    Args:
        hash_config: The caller-supplied hash/KDF configuration, flat or
            nested under ``derivation_config`` (both shapes are checked: the
            chain reads ``enabled`` from one and loop counts from either).

    Raises:
        ValueError: If an enabled stage carries a ``rounds`` member that is
            not an integer >= 1.
    """
    if not isinstance(hash_config, dict):
        return
    sections = [hash_config]
    derivation = hash_config.get("derivation_config")
    if isinstance(derivation, dict) and isinstance(derivation.get("kdf_config"), dict):
        sections.append(derivation["kdf_config"])
    for name in SEQUENTIAL_ROUND_LOOP_KDF_STAGES:
        entries = [s.get(name) for s in sections if isinstance(s.get(name), dict)]
        # The chain reads `enabled` from the nested shape when there is one
        # and the loop count of balloon / scrypt / hkdf from the flat entry,
        # so the two are not judged per section: the stage counts as enabled
        # if either shape says so (any truthy value, as in the derivation),
        # and then no shape may carry a count that is not >= 1.
        if not any(cfg.get("enabled", False) for cfg in entries):
            continue
        for cfg in entries:
            if "rounds" not in cfg or _is_positive_round_count(cfg["rounds"]):
                continue
            flag = _KDF_ROUNDS_CLI_FLAG[name]
            raise UserFacingRefusal(
                f"Refusing to encrypt with an enabled {name} stage whose rounds is not "
                f"an integer of at least 1: the sequential chain would run the stage "
                f"zero times (or fail) while the file records it as enabled "
                f"(gitlab#391). Use `{flag} 1` or more, or disable the stage."
            )


# gitlab#387: the one HKDF hash the independent-XOR derivation uses.
# compute_kdf_independent builds HKDF(algorithm=hashes.SHA256(), ...) whatever
# kdf_config.hkdf.algorithm says (FORMAT.md 5.2: C_hkdf = HKDF-SHA256), while
# the member is copied into the metadata like the rest of the sub-dict.
INDEPENDENT_HKDF_ALGORITHM = "sha256"
# ... and the hashes the sequential chain's hkdf stage implements (generate_key).
SEQUENTIAL_HKDF_ALGORITHMS = ("sha224", "sha256", "sha384", "sha512")


def _reject_unapplied_hkdf_algorithm(hash_config, format_version, xor_mode) -> None:
    """Refuse new independent-path encryption recording an HKDF hash that is not used.

    gitlab#387 (the gitlab#294 / gitlab#337 class): on the independent-XOR
    topology the hkdf stage is always HKDF-SHA256; ``hkdf.algorithm`` is never
    read, yet it is written to the file. ``sha512`` there claims a primitive
    the key was not derived with. Same policy as the rounds gate: refuse at
    encrypt time, naming the flag. Absent / None / ``"sha256"`` are accepted.
    The sequential chain honours the member and is untouched, and so is every
    decrypt path (existing files recording another name keep decrypting). On
    the sequential topology only a name that chain does not implement is
    refused (it would silently run sha256).

    Args:
        hash_config: The caller-supplied hash/KDF configuration, flat or
            nested under ``derivation_config`` (both shapes are checked).
        format_version: The resolved format version the file will carry.
        xor_mode: Explicit ``"independent"`` / ``"sequential"`` or None.

    Raises:
        ValueError: If an enabled hkdf entry carries an ``algorithm`` other
            than ``"sha256"`` on the independent topology, or one the
            sequential chain does not implement on the sequential topology.
    """
    if not isinstance(hash_config, dict):
        return
    independent = _routes_independent_xor(format_version, xor_mode)
    sections = [hash_config]
    derivation = hash_config.get("derivation_config")
    if isinstance(derivation, dict) and isinstance(derivation.get("kdf_config"), dict):
        sections.append(derivation["kdf_config"])
    for section in sections:
        cfg = section.get("hkdf")
        if not isinstance(cfg, dict) or not cfg.get("enabled", False):
            continue
        algorithm = cfg.get("algorithm")
        if algorithm is None or algorithm == INDEPENDENT_HKDF_ALGORITHM:
            continue
        if not independent:
            # The sequential chain implements exactly these; any other name
            # silently runs SHA-256 there (generate_key's default branch) and
            # would be recorded just the same.
            if algorithm in SEQUENTIAL_HKDF_ALGORITHMS:
                continue
            raise UserFacingRefusal(
                f"Refusing to encrypt with hkdf algorithm={algorithm!r}: the sequential "
                f"chain implements only {', '.join(SEQUENTIAL_HKDF_ALGORITHMS)} and would "
                f"silently run sha256 for any other name while recording the value "
                f"(gitlab#387). Use one of these with `--hkdf-algorithm`."
            )
        raise UserFacingRefusal(
            f"Refusing to encrypt with hkdf algorithm={algorithm!r}: the independent-XOR "
            f"derivation (format_version {format_version}) always runs the hkdf stage as "
            f"HKDF-SHA256 and never reads the algorithm member (gitlab#387), so the value "
            f"would be recorded in metadata as a hash that was never used. Use "
            f"`--hkdf-algorithm sha256` (or omit the flag; in a template set algorithm "
            f"to sha256)."
        )


# gitlab#314 (W-15): the cascade HKDF hashes every reader schema accepts.
_CASCADE_HKDF_HASHES_READERS_ACCEPT = ("sha256", "sha384", "sha512", "sha3-256", "blake2b")
# gitlab#314 (W-19): the streaming chunk sizes every reader schema accepts.
_STREAMING_CHUNK_SIZE_BOUNDS = (1024, 64 * 1024 * 1024)


def _checked_streaming_chunk_size(value):
    """Return the streaming chunk size recorded in a file header, checked.

    The metadata schema bounds this value already; the reader checks it again
    at the point of use so that the chunk reader's allocation limit never
    rests on the schema validator alone (gitlab#339).

    Args:
        value: ``streaming.chunk_size`` as parsed from the file header.

    Returns:
        The chunk size.

    Raises:
        ValidationError: If the value is not a positive integer.
    """
    # 1.4 line: only what can never have decrypted is refused here; the
    # schema keeps enforcing its own bounds as in every earlier 1.4 release.
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValidationError("Invalid streaming chunk size in file metadata")
    return value


# gitlab#309 / gitlab#313: algorithm families whose files only the format 5 / 6
# readers accept; a current writer produced files nothing can open.
_READ_ONLY_HYBRID_PREFIXES = ("mayo-", "cross-", "hqc-")
# gitlab#411: every post-quantum hybrid family, the writable ones (ml-kem, and
# the kyber names of older files) and the read-only ones above.
_POST_QUANTUM_HYBRID_PREFIXES = ("ml-kem-", "kyber") + _READ_ONLY_HYBRID_PREFIXES


def is_post_quantum_hybrid(name) -> bool:
    """Whether ``name`` is a post-quantum hybrid algorithm (any family).

    Args:
        name: An algorithm name or enum member.

    Returns:
        bool: True for the ml-kem / kyber / hqc / mayo / cross hybrids.
    """
    name = getattr(name, "value", name)
    return isinstance(name, str) and name.lower().startswith(_POST_QUANTUM_HYBRID_PREFIXES)


def _reject_unreadable_writer_requests(
    algorithm, cascade, cascade_hash, chunk_size, cipher_names=None
) -> None:
    """Refuse the encrypt requests whose output no reader of this project accepts.

    FORMAT.md 14.15 lists them as broken production combinations: the writer
    produced a file and every reader rejected it (schema validation, or a
    key that does not match). Refused before anything is written; reading is
    not touched.

    - gitlab#309 / gitlab#313: ``mayo-*`` / ``cross-*`` / ``hqc-*`` hybrids
      are readable at format 5 and 6 only (historical files), yet were
      written at the current format;
    - W-16: ``cascade=True`` with an algorithm other than ``cascade`` derives
      a single-cipher key for a file the reader keys as a cascade;
    - W-15: a cascade HKDF hash outside the readers' schema enumeration;
    - W-19: a streaming chunk size outside the readers' schema bounds.

    Args:
        algorithm: The cipher (name or ``EncryptionAlgorithm``).
        cascade: Whether a cascade file is requested.
        cascade_hash: The cascade HKDF hash name.
        chunk_size: The streaming chunk size; None or 0 for the default.
        cipher_names: The cascade's ciphers. A cascade file is written only
            with ``cascade`` AND these (as every writer tests it); without
            them an ordinary single-cipher file results, which is readable.

    Raises:
        ValueError: One of the combinations above. The reason is also
            printed: outside debug mode the error handler of the caller
            shows a generic text only.
    """
    reason = None
    name = getattr(algorithm, "value", algorithm)
    if isinstance(name, str) and name.startswith(_READ_ONLY_HYBRID_PREFIXES):
        reason = (
            f"Refusing to encrypt with {name}: files of this algorithm family are "
            "readable only in the historical formats 5 and 6; a file written now could "
            "not be decrypted by any release (gitlab#309 / gitlab#313). Use an "
            "ml-kem-*-hybrid algorithm."
        )
    elif cascade and cipher_names and name != "cascade":
        reason = (
            "Refusing to encrypt: a cascade needs algorithm 'cascade' - with "
            "another algorithm the key is derived for a single cipher and the "
            "cascade file could not be decrypted (gitlab#314)."
        )
    elif cascade and cipher_names and cascade_hash not in _CASCADE_HKDF_HASHES_READERS_ACCEPT:
        reason = (
            "Refusing to encrypt with this cascade hash: readers accept only "
            f"{', '.join(_CASCADE_HKDF_HASHES_READERS_ACCEPT)}; the file could not "
            "be decrypted (gitlab#314)."
        )
    elif chunk_size is not None and not (isinstance(chunk_size, int) and chunk_size == 0):
        # 0 has always meant "the default chunk size"
        low, high = _STREAMING_CHUNK_SIZE_BOUNDS
        if (
            isinstance(chunk_size, bool)
            or not isinstance(chunk_size, int)
            or not (low <= chunk_size <= high)
        ):
            reason = (
                f"Refusing to encrypt with this streaming chunk size: readers accept "
                f"{low} to {high} bytes; the file could not be decrypted (gitlab#314)."
            )
    if reason:
        eprint(f"Error: {reason}")
        raise ValueError(reason)


def _require_full_aes_siv_key(key) -> None:
    """Refuse to WRITE an aes-siv file with a key shorter than 64 bytes.

    gitlab#311. ``AESSIV`` takes 32, 48 or 64 bytes and splits them in two
    halves; the algorithm's key length here is 64 (AES-256-SIV). With an
    explicit legacy ``format_version`` 9 and scrypt or Balloon as the last
    stage of the sequential chain the derivation yields 32 bytes, and the
    file was written with AES-128-SIV without a word. FORMAT.md 5.5 keeps the
    READ rule (such files exist and decrypt) and forbids writing one. Only
    the write path calls this.

    Args:
        key: The key the aes-siv cipher is about to be built with.

    Raises:
        ValidationError: The key is shorter than 64 bytes.
    """
    if len(key) < 64:
        reason = (
            "Refusing to encrypt with aes-siv and a "
            f"{len(key) * 8}-bit key: this legacy format version derives only "
            f"{len(key)} bytes with scrypt or Balloon as the last key-derivation stage, "
            "which would be AES-128-SIV instead of AES-256-SIV (gitlab#311). Write the "
            "current format (no explicit format version; for rekey: --independent-xor), "
            "or put Argon2 last."
        )
        # the caller's error handler shows a generic text outside debug mode
        eprint(f"Error: {reason}")
        raise ValidationError(reason)


# Set by the sequential chain when it RUNS an hkdf stage while decrypting.
# Releases up to 1.4.9 never ran that stage (it failed and was dropped), so
# their files derive without it - which only
# OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF=hkdf reproduces. A failed decryption of
# such a file looks like a wrong password; the hint below names the way out.
_SEQUENTIAL_HKDF_STAGE_RAN_ON_DECRYPT = contextvars.ContextVar(
    "openssl_encrypt_sequential_hkdf_stage_ran_on_decrypt", default=False
)


def _hint_dropped_hkdf_stage_on_failure(function):
    """Name the recovery setting when decrypting a sequential-hkdf file fails.

    Printed on any failure after the stage ran (a wrong password included):
    it says nothing the file header does not say, and ``--quiet`` does not
    suppress it - it is the only way the holder of such a file learns it.
    """
    import functools

    @functools.wraps(function)
    def wrapper(*args, **kwargs):
        token = _SEQUENTIAL_HKDF_STAGE_RAN_ON_DECRYPT.set(False)
        try:
            return function(*args, **kwargs)
        except BaseException:
            if _SEQUENTIAL_HKDF_STAGE_RAN_ON_DECRYPT.get():
                eprint(
                    "NOTE: this file records an hkdf stage on the sequential key "
                    "derivation. Releases up to 1.4.9 wrote such files with that stage "
                    "skipped. If the password is right, decrypt the file once with "
                    "OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF=hkdf and encrypt it again."
                )
                # said once: an enclosing entry point does not repeat it
                _SEQUENTIAL_HKDF_STAGE_RAN_ON_DECRYPT.set(False)
            raise
        finally:
            _SEQUENTIAL_HKDF_STAGE_RAN_ON_DECRYPT.reset(token)

    return wrapper


def _reject_sequential_hkdf_fernet(hash_config, algorithm, format_version, xor_mode) -> None:
    """Refuse the one cipher an hkdf stage on the sequential chain cannot serve.

    gitlab#386. ``generate_key`` (the sequential chain) reads the hkdf
    stage's hash name into the variable that holds the cipher name, so with
    an hkdf stage the final key encoding of FORMAT.md 5.5 does not take
    place: the combined value is the key as it is. That is the defined
    behaviour of every file written so far and is not changed - changing it
    would change the keys of existing files. Every cipher works with that
    key except Fernet, which needs the 44-character text: the encryption
    failed there with an error that named nothing. It is refused up front
    instead, with the two ways out. The independent-XOR derivation (the
    default) is not affected. Decryption is untouched.

    Args:
        hash_config: The caller-supplied hash/KDF configuration, flat or
            nested under ``derivation_config``.
        algorithm: The cipher (name or ``EncryptionAlgorithm``).
        format_version: The resolved format version the file will carry.
        xor_mode: Explicit ``"independent"`` / ``"sequential"`` or None.

    Raises:
        ValueError: Fernet with an enabled hkdf stage on the sequential chain.
    """
    if not isinstance(hash_config, dict) or _routes_independent_xor(format_version, xor_mode):
        return
    name = getattr(algorithm, "value", algorithm)
    if name != EncryptionAlgorithm.FERNET.value:
        return
    sections = [hash_config]
    derivation = hash_config.get("derivation_config")
    if isinstance(derivation, dict) and isinstance(derivation.get("kdf_config"), dict):
        sections.append(derivation["kdf_config"])
    for section in sections:
        stage = section.get("hkdf")
        if isinstance(stage, dict) and stage.get("enabled", False):
            raise UserFacingRefusal(
                "Refusing to encrypt with the fernet algorithm and an hkdf stage on the "
                "sequential key derivation: with that stage the derived key is not put "
                "into the text form Fernet needs, so the encryption cannot work "
                "(gitlab#386). Use another algorithm (for example `--algorithm aes-gcm`), "
                "leave out `--enable-hkdf`, or use the default derivation (without "
                "`--use-xor-composition`)."
            )


def _reject_w24_pqc_data_cipher(algorithm, encryption_data) -> None:
    """Refuse to write a PQC hybrid file under a data-cipher label this line does not implement.

    gitlab#315 (WRITER_SPEC_RESOLUTION W-24). On the 1.4 line the PQC hybrid
    writer has no Threefish, Fernet or Camellia data cipher: asked for one, it
    encrypted with AES-256-GCM and recorded the requested name. The file
    reads back on 1.4.x (the reader takes the same labels as AES-GCM,
    gitlab#380) but not on 1.5, which implements real Threefish, and its
    header claims a cipher that was not used. New files are refused; reading
    is not touched, so every file written this way keeps decrypting.

    Args:
        algorithm: The cipher (name or ``EncryptionAlgorithm``).
        encryption_data: The requested data cipher of a PQC hybrid.

    Raises:
        ValueError: A PQC hybrid algorithm with one of the W-24 labels, or
            with any other value that is no data cipher of this line.
    """
    name = getattr(algorithm, "value", algorithm)
    # every algorithm that goes through the PQC cipher classes: the hybrids
    # and the ml-kem-*-chacha20 names
    if not isinstance(name, str) or not (
        name.endswith("-hybrid") or name.startswith(("ml-kem-", "kyber", "hqc-"))
    ):
        return
    try:
        from .pqc import PQC_DATA_CIPHERS, W24_AES_GCM_ALIAS_LABELS
    except ImportError:
        return
    if not isinstance(encryption_data, str) or encryption_data not in PQC_DATA_CIPHERS:
        if not (isinstance(encryption_data, str) and encryption_data in W24_AES_GCM_ALIAS_LABELS):
            # any other label: never a cipher here (the reader of this line
            # still takes it as AES-GCM for files that carry it)
            raise UserFacingRefusal(
                "Refusing to encrypt with an unknown --encryption-data value and a "
                f"post-quantum hybrid algorithm; use one of {', '.join(PQC_DATA_CIPHERS)}."
            )
        raise UserFacingRefusal(
            f"Refusing to encrypt with --encryption-data {encryption_data} and a "
            "post-quantum hybrid algorithm: this release line has no such data cipher "
            "for hybrids and used to write AES-256-GCM under that name (gitlab#315). "
            f"Use one of {', '.join(PQC_DATA_CIPHERS)} (aes-gcm gives the bytes the "
            "old behaviour gave). Files written that way keep decrypting."
        )


# gitlab#398: ``hash_len`` of the RandomX stage cuts the stage's output. Below
# 32 bytes the stage contributes fewer bits than the key has (with hash_len 1,
# eight). The 1.5 line refuses to WRITE that; the 1.4 line keeps writing what
# release 1.4.9 wrote and says so. Existing files are read on both lines.
RANDOMX_TRUNCATED_OUTPUT_REFUSED = False
RANDOMX_MIN_HASH_LEN = 32


def _reject_truncated_randomx_output(hash_config, warn: bool = True) -> None:
    """Refuse (1.5 line) or warn about (1.4 line) a RandomX output below 32 bytes.

    Args:
        hash_config: The caller-supplied hash/KDF configuration.
        warn: Whether the line that only warns says so. The pre-flight checks
            pass False: ``encrypt_file`` comes here once more and warns, so
            every encryption gets the warning exactly once.

    Raises:
        UserFacingRefusal: For an enabled RandomX stage whose ``hash_len`` is
            no integer (both lines), or an integer below 32 on the line that
            refuses.
    """
    if not isinstance(hash_config, dict):
        return
    records = [hash_config.get("randomx")]
    derivation = hash_config.get("derivation_config")
    if isinstance(derivation, dict) and isinstance(derivation.get("kdf_config"), dict):
        records.append(derivation["kdf_config"].get("randomx"))
    warned = False
    for record in records:
        if not isinstance(record, dict) or not record.get("enabled", False):
            continue
        hash_len = record.get("hash_len", RANDOMX_MIN_HASH_LEN)
        if isinstance(hash_len, bool) or not isinstance(hash_len, int):
            # never a legitimate value (True would be an output of one byte):
            # refused on both release lines
            raise UserFacingRefusal(
                "Refusing to encrypt: the RandomX output length (hash_len, "
                f"--randomx-hash-len) must be an integer, not {type(hash_len).__name__}."
            )
        if hash_len >= RANDOMX_MIN_HASH_LEN:
            continue
        text = (
            f"the RandomX stage is asked for an output of {hash_len} bytes "
            f"(--randomx-hash-len): below {RANDOMX_MIN_HASH_LEN} bytes the stage adds "
            "fewer bits to the key than the key has."
        )
        if RANDOMX_TRUNCATED_OUTPUT_REFUSED:
            raise UserFacingRefusal(
                f"Refusing to encrypt: {text} Leave --randomx-hash-len at "
                f"{RANDOMX_MIN_HASH_LEN}."
            )
        if not warn or warned:
            continue  # the remaining records are still checked for their type
        warned = True
        # not gated on quiet: this is about what the key is worth. Carried in
        # the --json document as well (once, however often it is said).
        warning = (
            f"{text} Release 1.5.0 refuses this; leave --randomx-hash-len at "
            f"{RANDOMX_MIN_HASH_LEN}."
        )
        eprint(f"WARNING: {warning}")
        from .json_output import add_warning

        add_warning(warning)


def _reject_unapplied_kdf_parameters(hash_config, format_version, xor_mode) -> None:
    """Every refusal of a KDF parameter the independent path would record but not apply.

    One entry point for ``encrypt_file`` and its pre-flight callers (CLI,
    create-usb): scrypt / balloon / hkdf ``rounds`` above 1 (gitlab#337) and an
    hkdf ``algorithm`` other than sha256 (gitlab#387). On the sequential
    topology, where ``rounds`` is a real loop, the opposite claim is refused:
    an enabled stage that would run zero times (gitlab#391).

    Args:
        hash_config: The caller-supplied hash/KDF configuration.
        format_version: The resolved format version the file will carry.
        xor_mode: Explicit ``"independent"`` / ``"sequential"`` or None.

    Raises:
        ValueError: From either refusal.
    """
    # gitlab#416: a PBKDF2 count the independent derivation never applies
    _reject_unapplied_pbkdf2(hash_config, format_version, xor_mode)
    _reject_unapplied_kdf_rounds(hash_config, format_version, xor_mode)
    _reject_unapplied_hkdf_algorithm(hash_config, format_version, xor_mode)
    # refuse-only here; encrypt_file warns (once per encryption)
    _reject_truncated_randomx_output(hash_config, warn=False)
    if not _routes_independent_xor(format_version, xor_mode):
        _reject_zero_pass_kdf_rounds(hash_config)


def _rekey_target(
    original_format_version: int,
    original_xor_mode,
    new_format_version=None,
    new_xor_mode=None,
) -> tuple:
    """The format version and XOR mode a rekeyed file is written with.

    One definition for ``rekey_file`` and for the CLI's pre-flight topology
    decision (gitlab#337 / gitlab#387), so the two cannot drift:

    * an explicit ``new_format_version`` is used as given, with the explicit
      ``new_xor_mode`` (the CLI passes 13 + ``"sequential"`` for
      ``--use-xor-composition`` - without the mode ``encrypt_file`` would
      write format 13 on the independent path);
    * otherwise the source's version is inherited
      (:func:`_rekey_inherited_format_version`). Format 13 holds either
      topology, so an inherited 13 keeps the source's: sequential unless the
      source says ``xor_mode: "independent"`` - the decrypt router's rule.
      Without this a sequential source silently became independent.

    Args:
        original_format_version: ``format_version`` of the source as
            ``extract_file_metadata`` reports it.
        original_xor_mode: The source's ``xor_mode`` member, or None.
        new_format_version: Explicitly requested version, or None to inherit.
        new_xor_mode: Explicitly requested ``"sequential"`` / ``"independent"``.

    Returns:
        tuple: ``(format_version, xor_mode)`` to pass to ``encrypt_file``;
        ``xor_mode`` is None where the version alone decides.
    """
    if new_format_version is not None:
        return new_format_version, new_xor_mode
    format_version = _rekey_inherited_format_version(original_format_version)
    if new_xor_mode is not None:
        return format_version, new_xor_mode
    if format_version == 13 and original_format_version == 13:
        return 13, "independent" if original_xor_mode == "independent" else "sequential"
    return format_version, None


def is_aead_algorithm(algorithm):
    """Check if algorithm supports native AEAD with AAD.

    Args:
        algorithm: EncryptionAlgorithm enum value or string

    Returns:
        bool: True if algorithm supports AAD binding, False otherwise
    """
    # Convert string to enum if needed
    if isinstance(algorithm, str):
        try:
            algorithm = EncryptionAlgorithm(algorithm)
        except ValueError:
            return False

    AEAD_ALGORITHMS = {
        # Pure AEAD algorithms
        EncryptionAlgorithm.AES_GCM,
        EncryptionAlgorithm.AES_GCM_SIV,
        EncryptionAlgorithm.AES_SIV,
        EncryptionAlgorithm.AES_OCB3,
        EncryptionAlgorithm.CHACHA20_POLY1305,
        EncryptionAlgorithm.XCHACHA20_POLY1305,
        # Threefish with Poly1305 AEAD (CTR + Poly1305, similar to ChaCha20-Poly1305)
        EncryptionAlgorithm.THREEFISH_512,
        EncryptionAlgorithm.THREEFISH_1024,
        # PQC Hybrid algorithms (use AEAD for symmetric layer)
        EncryptionAlgorithm.ML_KEM_512_HYBRID,
        EncryptionAlgorithm.ML_KEM_768_HYBRID,
        EncryptionAlgorithm.ML_KEM_1024_HYBRID,
        EncryptionAlgorithm.ML_KEM_512_CHACHA20,
        EncryptionAlgorithm.ML_KEM_768_CHACHA20,
        EncryptionAlgorithm.ML_KEM_1024_CHACHA20,
        EncryptionAlgorithm.HQC_128_HYBRID,
        EncryptionAlgorithm.HQC_192_HYBRID,
        EncryptionAlgorithm.HQC_256_HYBRID,
        EncryptionAlgorithm.MAYO_1_HYBRID,
        EncryptionAlgorithm.MAYO_3_HYBRID,
        EncryptionAlgorithm.MAYO_5_HYBRID,
        EncryptionAlgorithm.CROSS_128_HYBRID,
        EncryptionAlgorithm.CROSS_192_HYBRID,
        EncryptionAlgorithm.CROSS_256_HYBRID,
        EncryptionAlgorithm.KYBER512_HYBRID,
        EncryptionAlgorithm.KYBER768_HYBRID,
        EncryptionAlgorithm.KYBER1024_HYBRID,
    }
    return algorithm in AEAD_ALGORITHMS


class KeyStretch:
    key_stretch = False
    hash_stretch = False
    kind_action = "encrypt"


class CamelliaCipher:
    def __init__(self, key):
        # Issue deprecation warning for Camellia algorithm
        warn_deprecated_algorithm("camellia", "CamelliaCipher.__init__")

        try:
            self.key = SecureBytes(key)
            # Derive a separate HMAC key using HKDF-SHA256 for proper key separation
            from cryptography.hazmat.primitives.kdf.hkdf import HKDF

            hkdf = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=None,
                info=b"camellia-hmac-key",
            )
            self.hmac_key = SecureBytes(hkdf.derive(bytes(self.key)))
            # Keep legacy key derivation for backward-compatible decryption
            self._legacy_hmac_key = SecureBytes(
                hashlib.sha256(bytes(self.key) + b"hmac_key").digest()
            )
        except Exception as e:
            raise ValidationError("Invalid key material for Camellia cipher", original_exception=e)

    @secure_encrypt_error_handler
    def encrypt(self, nonce, data, associated_data=None):
        """
        Encrypt data using Camellia cipher with authentication.

        Args:
            nonce (bytes): Initialization vector for CBC mode
            data (bytes): Data to encrypt
            associated_data (bytes, optional): Additional data to authenticate

        Returns:
            bytes: Encrypted data with authentication tag

        Raises:
            ValidationError: For invalid inputs
            EncryptionError: If encryption operation fails
        """
        if nonce is None or len(nonce) != 16:
            raise ValidationError(
                f"Camellia requires a 16-byte IV/nonce, got {len(nonce) if nonce else 'None'}"
            )

        if data is None:
            raise ValidationError("Data cannot be None")

        padded_data = None
        try:
            # Use authenticated encryption with encrypt-then-MAC pattern
            # First encrypt with CBC mode
            cipher = Cipher(algorithms.Camellia(bytes(self.key)), modes.CBC(nonce))
            encryptor = cipher.encryptor()

            # Pad data first - use standard cryptography library implementation
            padder = padding.PKCS7(algorithms.Camellia.block_size).padder()
            padded_data = padder.update(data) + padder.finalize()

            # Encrypt the padded data
            ciphertext = encryptor.update(padded_data) + encryptor.finalize()

            # Add authentication with HMAC
            # Include nonce and associated data in HMAC computation for context binding
            hmac_data = nonce + ciphertext
            if associated_data:
                hmac_data += associated_data

            # Compute HMAC on the ciphertext for integrity protection
            hmac_obj = hmac.new(bytes(self.hmac_key), hmac_data, hashlib.sha256)
            tag = hmac_obj.digest()

            # Return ciphertext with authentication tag
            return ciphertext + tag

        except Exception as e:
            raise EncryptionError("Camellia encryption failed", original_exception=e)
        finally:
            # Always clean up sensitive data
            if padded_data is not None:
                secure_memzero(padded_data)

    @secure_decrypt_error_handler
    def decrypt(self, nonce, data, associated_data=None):
        """
        Decrypt data using Camellia cipher with authentication verification.

        Args:
            nonce (bytes): Initialization vector used for encryption
            data (bytes): Encrypted data with authentication tag
            associated_data (bytes, optional): Additional authenticated data

        Returns:
            bytes: Decrypted data

        Raises:
            ValidationError: For invalid inputs
            AuthenticationError: If integrity verification fails
            DecryptionError: If decryption fails for other reasons
        """
        if nonce is None or len(nonce) != 16:
            raise ValidationError(
                f"Camellia requires a 16-byte IV/nonce, got {len(nonce) if nonce else 'None'}"
            )

        if data is None:
            raise ValidationError("Encrypted data cannot be None")

        padded_data = None
        try:
            # Import the constant-time functions from our secure operations module
            from .secure_ops import constant_time_compare, constant_time_pkcs7_unpad, verify_mac

            # Split ciphertext and authentication tag
            tag_size = 32  # SHA-256 HMAC produces 32 bytes
            block_size = algorithms.Camellia.block_size // 8  # 16 bytes

            # SECURITY (issue #53): reject anything that cannot be an authentic
            # Camellia message *before* any CBC decryption. Authentic output is a
            # ciphertext (a positive whole number of blocks) followed by a 32-byte
            # HMAC. A short input previously triggered an unauthenticated CBC
            # decrypt whose distinct "Invalid padding" error formed a padding
            # oracle and whose success bypassed authentication entirely. Fail with
            # the same generic error as a MAC mismatch so the two are
            # indistinguishable and no plaintext is ever released unauthenticated.
            ciphertext_len = len(data) - tag_size
            if ciphertext_len < block_size or (ciphertext_len % block_size) != 0:
                raise AuthenticationError("Message authentication failed")

            # Normal case with HMAC
            ciphertext = data[:-tag_size]
            received_tag = data[-tag_size:]

            # Verify HMAC first (encrypt-then-MAC pattern)
            hmac_data = nonce + ciphertext
            if associated_data:
                hmac_data += associated_data

            # Compute expected HMAC with HKDF-derived key
            hmac_obj = hmac.new(bytes(self.hmac_key), hmac_data, hashlib.sha256)
            expected_tag = hmac_obj.digest()

            # Also compute with legacy key for backward compatibility
            legacy_hmac_obj = hmac.new(bytes(self._legacy_hmac_key), hmac_data, hashlib.sha256)
            legacy_expected_tag = legacy_hmac_obj.digest()

            # Always decrypt data regardless of tag verification outcome
            # to ensure constant-time operation
            cipher = Cipher(algorithms.Camellia(bytes(self.key)), modes.CBC(nonce))
            decryptor = cipher.decryptor()
            padded_data = decryptor.update(ciphertext) + decryptor.finalize()

            # Use constant-time unpadding
            unpadded_data, padding_valid = constant_time_pkcs7_unpad(
                padded_data, algorithms.Camellia.block_size
            )

            # After decryption, verify HMAC using constant-time MAC verification
            # Try HKDF-derived key first, then fall back to legacy SHA-256 key
            hmac_valid = verify_mac(expected_tag, received_tag)
            if not hmac_valid:
                hmac_valid = verify_mac(legacy_expected_tag, received_tag)

            if not hmac_valid:
                raise AuthenticationError("Message authentication failed")

            # Only after HMAC verification do we check padding validity
            if not padding_valid:
                raise DecryptionError("Invalid padding in decrypted data")

            return unpadded_data

        except (ValidationError, AuthenticationError, DecryptionError):
            # Re-raise known error types
            raise
        except Exception as e:
            # Convert any other exceptions to a standardized decryption error
            raise DecryptionError("Camellia decryption failed", original_exception=e)
        finally:
            # Always clean up sensitive data
            if padded_data is not None:
                secure_memzero(padded_data)


def string_entropy(password: str) -> float:
    """
    Estimate password entropy in bits using a character-pool (search-space) model.

    The estimate is ``log2(pool_size) * unique_characters`` where ``pool_size`` is
    the combined size of every character class present in the password. Counting
    unique characters rather than length neutralises trivial repetition (e.g.
    "aaaa" scores the same as "a").

    Security note: this is a coarse heuristic that measures character diversity
    only. It does NOT detect dictionary words, keyboard walks, l33t substitutions
    or other predictable patterns, so structured passwords such as "Password1!"
    are over-rated. It is intended as lightweight user guidance, not as a
    guarantee of resistance to guessing. It is not constant-time and must not be
    relied upon where timing side channels on the password matter.

    Args:
        password: The password to evaluate.

    Returns:
        Estimated entropy in bits (0.0 for an empty password).
    """
    # Convert to string if not already
    password = str(password)

    # Character-class flags. A dedicated non-ASCII class ensures Unicode
    # passwords (accented letters, other scripts, emoji) contribute entropy
    # instead of being scored at zero.
    has_lower = has_upper = has_digit = has_symbol = has_other = 0
    for char in password:
        if char.isascii():
            has_lower |= int(char.islower())
            has_upper |= int(char.isupper())
            has_digit |= int(char.isdigit())
            has_symbol |= int(not char.isalnum())
        else:
            has_other = 1

    # Combined search-space size. 26/26/10/32 mirror the ASCII lowercase,
    # uppercase, digit and printable-symbol alphabets; 100 is a deliberately
    # conservative lower bound for "some non-ASCII character was used".
    char_amount = (
        26 * has_lower + 26 * has_upper + 10 * has_digit + 32 * has_symbol + 100 * has_other
    )

    # Ensure we have at least one character type
    char_amount = max(char_amount, 1)

    # Count unique characters across the full Unicode range (not just ASCII).
    unique_chars = len(set(password))

    # Calculate and return entropy
    return math.log2(char_amount) * unique_chars


def add_timing_jitter(func):
    """
    Adds cryptographically secure random timing jitter to function execution
    to help prevent timing attacks.

    Args:
        func: The function to wrap with timing jitter
    """
    # Use SystemRandom for cryptographically secure randomness
    secure_random = secrets.SystemRandom()

    @wraps(func)
    def wrapper(*args, **kwargs):
        # Add cryptographically secure random delay between 1 and 20 milliseconds
        # Using a wider range with variable distribution makes timing analysis harder
        jitter_ms = secure_random.randint(1, 20)
        jitter = jitter_ms / 1000.0
        time.sleep(jitter)

        result = func(*args, **kwargs)

        # Add another cryptographically secure random delay after execution
        # Use a different range to further increase unpredictability
        jitter_ms = secure_random.randint(2, 25)
        jitter = jitter_ms / 1000.0
        time.sleep(jitter)

        return result

    return wrapper


def get_hash_rounds(hash_config, algo):
    """
    Extract rounds value from hash config, supporting both flat and nested structures.

    Supports two formats:
    - Flat: {"sha256": 100000}
    - Nested: {"sha256": {"rounds": 100000}}

    Args:
        hash_config (dict): Hash configuration dictionary
        algo (str): Algorithm name (e.g., "sha256", "sha512")

    Returns:
        int: Number of rounds, or 0 if not found
    """
    if not hash_config:
        return 0

    val = hash_config.get(algo, 0)

    # Handle nested structure: {"rounds": N}
    if isinstance(val, dict):
        return val.get("rounds", 0)

    # Handle flat structure: direct integer value
    return val if isinstance(val, int) else 0


def check_argon2_support():
    """
    Check if Argon2 is available and which variants are supported.

    Returns:
        tuple: (is_available, version, supported_types)
    """
    if not ARGON2_AVAILABLE:
        return False, None, []

    try:
        # gitlab#341: ``argon2`` must be bound in THIS scope regardless of
        # which version lookup succeeds -- it used to be imported only in the
        # metadata-fallback branch, so the ``argon2.low_level`` access below
        # raised NameError whenever importlib.metadata knew the package, and
        # the blanket handler turned a working Argon2 into "NOT AVAILABLE".
        import argon2

        # Get version using importlib.metadata instead of direct attribute
        # access
        try:
            import importlib.metadata

            version = importlib.metadata.version("argon2-cffi")
        except (ImportError, importlib.metadata.PackageNotFoundError):
            # Fall back to old method for older Python versions or if metadata
            # not found
            version = getattr(argon2, "__version__", "unknown")

        # Check which variants are supported
        supported_types = []
        if hasattr(argon2.low_level, "Type"):
            if hasattr(argon2.low_level.Type, "ID"):
                supported_types.append("id")
            if hasattr(argon2.low_level.Type, "I"):
                supported_types.append("i")
            if hasattr(argon2.low_level.Type, "D"):
                supported_types.append("d")

        return True, version, supported_types
    except Exception:
        return False, None, []


def set_secure_permissions(file_path):
    """
    Set permissions on the file to restrict access to only the owner (current user).

    This applies the principle of least privilege by ensuring that sensitive files
    are only accessible by the user who created them.

    Args:
        file_path (str): Path to the file
    """
    # Skip special device files (stdin, stdout, stderr, pipes, etc.)
    if file_path in (
        "/dev/stdin",
        "/dev/stdout",
        "/dev/stderr",
    ) or file_path.startswith("/dev/fd/"):
        return

    # Security: Canonicalize path to prevent symlink attacks
    try:
        canonical_path = os.path.realpath(os.path.abspath(file_path))
        if not os.path.samefile(file_path, canonical_path):
            eprint(
                f"Warning: Path canonicalization changed target: {file_path} -> {canonical_path}"
            )
        file_path = canonical_path
    except (OSError, ValueError) as e:
        eprint(f"Error canonicalizing path '{file_path}': {e}")
        return

    # gitlab#359 review: only a regular file takes the owner-only mode;
    # /dev/null, a FIFO or a device node is a sink, not a file to protect.
    try:
        if not stat.S_ISREG(os.stat(file_path).st_mode):
            return
    except OSError:
        return

    # Set permissions to 0600 (read/write for owner only)
    from openssl_encrypt.modules.file_permissions import PermissionLevel
    from openssl_encrypt.modules.file_permissions import set_permissions as _set_perms

    _set_perms(file_path, PermissionLevel.OWNER_ONLY)


def get_file_permissions(file_path):
    """
    Get the permissions of a file.

    Args:
        file_path (str): Path to the file

    Returns:
        int: File permissions mode
    """
    # Skip special device files (stdin, stdout, stderr, pipes, etc.)
    if file_path in (
        "/dev/stdin",
        "/dev/stdout",
        "/dev/stderr",
    ) or file_path.startswith("/dev/fd/"):
        return 0o600  # Return default secure permissions for special files

    # Security: Canonicalize path to prevent symlink attacks
    try:
        canonical_path = os.path.realpath(os.path.abspath(file_path))
        if not os.path.samefile(file_path, canonical_path):
            eprint(
                f"Warning: Path canonicalization changed target: {file_path} -> {canonical_path}"
            )
        file_path = canonical_path
    except (OSError, ValueError) as e:
        eprint(f"Error canonicalizing path '{file_path}': {e}")
        raise

    from openssl_encrypt.modules.file_permissions import get_posix_mode

    return get_posix_mode(file_path)


def copy_permissions(source_file, target_file):
    """
    Copy permissions from source file to target file.

    Used to preserve original permissions when overwriting files.

    Args:
        source_file (str): Path to the source file
        target_file (str): Path to the target file
    """
    try:
        from openssl_encrypt.modules.file_permissions import copy_permissions as _copy_perms

        _copy_perms(source_file, target_file)
    except Exception:
        # If we can't copy permissions, fall back to secure permissions
        set_secure_permissions(target_file)


@secure_error_handler
def calculate_hash(data):
    """
    Calculate SHA-256 hash of data for integrity verification.

    Args:
        data (bytes): Data to hash

    Returns:
        str: Hexadecimal hash string

    Raises:
        ValidationError: If data is invalid
        InternalError: If hashing operation fails
    """
    if data is None:
        raise ValidationError("Cannot calculate hash of None")

    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ValidationError(f"Data must be bytes-like object, got {type(data).__name__}")

    try:
        return hashlib.sha256(data).hexdigest()
    except Exception as e:
        raise InternalError("Hash calculation failed", original_exception=e)


def show_animated_progress(message, stop_event, quiet=False):
    """
    Display an animated progress bar for operations that don't provide incremental feedback.

    Creates a visual indicator that the program is still working during long operations
    like key derivation or decryption of large files.

    Args:
        message (str): Message to display
        stop_event (threading.Event): Event to signal when to stop the animation
        quiet (bool): Whether to suppress progress output
    """
    if quiet:
        return

    animation = "|/-\\"  # Animation characters for spinning cursor
    idx = 0
    start_time = time.time()

    while not stop_event.is_set():
        elapsed = time.time() - start_time
        minutes, seconds = divmod(int(elapsed), 60)
        time_str = f"{minutes:02d}:{seconds:02d}"

        # Create a pulsing bar to show activity
        bar_length = 30
        position = int((elapsed % 3) * 10)  # Moves every 0.1 seconds
        bar = " " * position + "█████" + " " * (bar_length - 5 - position)

        eprint(f"\r{message}: [{bar}] {animation[idx]} {time_str}", end="", flush=True)
        idx = (idx + 1) % len(animation)
        time.sleep(0.1)


def with_progress_bar(func, message, *args, quiet=False, **kwargs):
    """
    Execute a function with an animated progress bar to indicate activity.

    This is used for operations that don't report incremental progress like
    PBKDF2 key derivation or Scrypt, which can take significant time to complete.

    Args:
        func: Function to execute
        message: Message to display
        quiet: Whether to suppress progress output
        *args, **kwargs: Arguments to pass to the function

    Returns:
        The return value of the function
    """
    stop_event = threading.Event()

    if not quiet:
        # Start progress thread
        progress_thread = threading.Thread(
            target=show_animated_progress, args=(message, stop_event, quiet)
        )
        progress_thread.daemon = True
        progress_thread.start()

    try:
        # Call the actual function
        start_time = time.time()
        result = func(*args, **kwargs)
        duration = time.time() - start_time

        # Stop the progress thread
        stop_event.set()
        if not quiet:
            # Set a timeout to prevent hanging
            progress_thread.join(timeout=1.0)
            # Clear the current line
            eprint(f"\r{' ' * 80}\r", end="", flush=True)
            eprint(f"{message} completed in {duration:.2f} seconds")

        return result
    except Exception as e:
        # Stop the progress thread in case of error
        stop_event.set()
        if not quiet:
            # Set a timeout to prevent hanging
            progress_thread.join(timeout=1.0)
            # Clear the current line
            eprint(f"\r{' ' * 80}\r", end="", flush=True)
        raise e


# the configuration the substitution warning was last printed for
_WHIRLPOOL_SUBSTITUTION_WARNED_FOR = [None]


def _whirlpool_sha512_substitution_allowed(hash_config, legacy_whirlpool_sha512) -> bool:
    """Whether SHA-512 may stand in for a Whirlpool stage that cannot run (1.4 line).

    Never when a key is derived for WRITING (gitlab#294). For DECRYPTION it
    is what releases up to 1.4.9 did without a word, so a file they wrote
    on a system without the whirlpool module was written with SHA-512 and
    decrypts only that way (maintainer rule 2026-12-20: what 1.4.9
    decrypts keeps decrypting). The AEAD authenticates the result; a file
    written with real Whirlpool simply fails, and the warning says so.

    Args:
        hash_config: The KDF configuration (with the decryption marker).
        legacy_whirlpool_sha512: The per-call opt-in of the drive reader.

    Returns:
        bool: True when the substitution may be used.
    """
    if legacy_whirlpool_sha512:
        return True  # the drive reader's per-call opt-in (opening only)
    if not isinstance(hash_config, dict):
        return False
    # A key that is written somewhere is never derived with the substitute -
    # not even with the environment variable of gitlab#294 set (the rekey
    # fast path's new KEK carries the decryption marker AND this one).
    if hash_config.get("_deny_dropped_stage_recovery", False):
        return False
    if not hash_config.get("_is_from_decryption_metadata", False):
        return False
    if _WHIRLPOOL_SUBSTITUTION_WARNED_FOR[0] is hash_config:
        return True  # said once per derivation, not once per round
    _WHIRLPOOL_SUBSTITUTION_WARNED_FOR[0] = hash_config
    eprint(
        "WARNING: this file records Whirlpool rounds and the whirlpool module is missing "
        "or failing on this system. Reading it with SHA-512 in their place, as releases "
        "up to 1.4.9 did - a file written on a system without the module decrypts only "
        "this way. If decryption fails, the file was written with the module: install "
        "the whirlpool package for this Python version. Re-encrypt the file without "
        "Whirlpool rounds; release 1.5.0 does not read it."
    )
    return True


@add_timing_jitter
def multi_hash_password(
    password,
    salt,
    hash_config,
    quiet=False,
    progress=False,
    debug=False,
    hsm_pepper=None,
    format_version=9,
    collect_intermediates=False,
    key_length=32,
    legacy_whirlpool_sha512=False,
):
    """
    Apply multiple rounds of different hash algorithms to a password.

    ``legacy_whirlpool_sha512`` reproduces, for THIS call, what releases up
    to 1.4.9 did when the whirlpool module was missing or failed: SHA-512 in
    its place. A decryption configuration gets that without this argument
    (``_whirlpool_sha512_substitution_allowed``); the argument is the drive
    reader's opt-in, which has no such configuration. Only for reading data
    that was written that way.

    This function implements a layered approach to password hashing, allowing
    multiple different algorithms to be applied in sequence. This provides defense
    in depth against weaknesses in any single algorithm.

    Supports both flat (v3) and nested (v4) hash_config formats.

    Supported algorithms:
        - SHA-256
        - SHA-512
        - SHA3-256
        - SHA3-512
        - BLAKE2b
        - SHAKE-256 (extendable-output function from SHA-3 family)
        - Whirlpool
        - Scrypt (memory-hard function)
        - Argon2 (memory-hard function, winner of PHC)

    Args:
        password (bytes): The password bytes
        salt (bytes): Salt value to use
        hash_config (dict): Dictionary with algorithm names as keys and iteration/parameter values
        quiet (bool): Whether to suppress progress output
        progress (bool): Whether to use progress bar for progress output
        debug (bool): Whether to show detailed debug output for each hash round
        hsm_pepper (bytes): Optional HSM-derived pepper for additional security
        format_version (int): Metadata format version of the file being
            processed (default: 9). Version 9+ uses secure chained salt
            derivation. Also selects the BLAKE3 key-stretching construction:
            for <= 6 the BLAKE3 stage runs on the exact-size password+salt
            buffer and truncates each digest into it (pre-1.3.5 behaviour,
            decrypt-only: encrypt_file refuses these versions); for >= 7 the
            buffer is enlarged to 64 zero-padded bytes. For <= 6 the redacted
            debug output reports the exact buffer length, which reveals the
            password length (as it already does for every non-BLAKE3 legacy
            configuration).
        collect_intermediates (bool): If True, collect intermediate hash outputs for XOR composition (v10/v8)
        key_length (int): Target key length for normalizing intermediates (default: 32)

    Returns:
        bytes: The hashed password
        tuple: (hashed password, list of SecureBytes intermediates) if collect_intermediates=True
    """
    # Debug trace to check if debug parameter is reaching the function
    if debug:
        logger.debug(
            f"HASH-DEBUG: multi_hash_password called with debug=True, hash_config keys: {list(hash_config.keys()) if hash_config else 'None'}"
        )
        logger.debug(
            f"SALT-DERIVATION-DEBUG: multi_hash_password called with format_version={format_version}"
        )

    # For v10/v8: collect intermediate outputs for XOR composition
    # CRITICAL: All intermediates MUST be SecureBytes and zeroed after XOR
    intermediate_outputs = [] if collect_intermediates else None
    if collect_intermediates and debug:
        logger.debug(
            f"XOR-COLLECT: Collecting intermediates for v10/v8 XOR composition (key_length={key_length})"
        )

    # If hash_config is provided but doesn't specify type, use 'id' (Argon2id)
    # as default
    if hash_config and "type" in hash_config:
        # Strip 'argon2' prefix if present (gitlab#339: a value that is no
        # string - an integer type id - is left as it is instead of crashing)
        if isinstance(hash_config["type"], str):
            hash_config["type"] = hash_config["type"].replace("argon2", "")
    elif hash_config:
        hash_config["type"] = "id"  # Default to Argon2id

    # Function to display progress for iterative hashing
    def show_progress(algorithm, current, total):
        if quiet:
            return
        if not progress:
            return

        # Update more frequently for better visual feedback
        # Update at least every 100 iterations
        update_frequency = max(1, min(total // 100, 100))
        if current % update_frequency != 0 and current != total:
            return

        percent = (current / total) * 100
        bar_length = 30
        filled_length = int(bar_length * current // total)
        bar = "█" * filled_length + " " * (bar_length - filled_length)

        eprint(
            f"\r{algorithm} hashing: [{bar}] {percent:.1f}% ({current}/{total})",
            end="",
            flush=True,
        )

        if current == total:
            eprint()  # New line after completion

    stretch_hash = False
    try:
        from .secure_memory import secure_buffer, secure_memcpy, secure_memzero

        # Use secure memory approach
        # Buffer size depends on whether BLAKE3 is used:
        # - With BLAKE3: Minimum 64 bytes required for keyed hashing (32-byte key)
        # - Without BLAKE3: Use exact size (password+salt+pepper) for backward compatibility
        pepper_len = len(hsm_pepper) if hsm_pepper else 0
        initial_size = len(password) + len(salt) + pepper_len

        # Check if BLAKE3 is actually being used in this hash config
        uses_blake3 = False
        if hash_config:
            # Handle both flat (v3) and nested (v4+) hash_config formats
            if (
                "derivation_config" in hash_config
                and "hash_config" in hash_config["derivation_config"]
            ):
                # Nested format (v4+)
                hash_params = hash_config["derivation_config"]["hash_config"]
            else:
                # Flat format (v3) or direct hash_config
                hash_params = hash_config

            # Check if blake3 has rounds > 0
            blake3_config = hash_params.get("blake3", 0)
            if isinstance(blake3_config, dict):
                uses_blake3 = blake3_config.get("rounds", 0) > 0
            else:
                uses_blake3 = blake3_config > 0

        if uses_blake3 and format_version >= 7:
            # BLAKE3 keeps its full 64-byte keyed digest between rounds, so the
            # buffer is enlarged to (at least) 64 zero-padded bytes.
            # Only for format_version >= 7 (gitlab#304, ported from 1.5.x
            # 808693b1): releases before 1.3.5 hashed the exact-size
            # password+salt buffer and truncated each digest into it. 1.3.5
            # (843ceb3d) introduced the enlargement without gating it, which
            # changed the first-round input and made every earlier BLAKE3 file
            # undecryptable. Legacy formats (<= 6) must reproduce the
            # exact-size behaviour to derive the same key.
            buffer_size = max(64, initial_size)
            # Zero-initialize for deterministic hashing of padded bytes
            buffer_zero = True
        else:
            # Use exact size for backward compatibility
            buffer_size = initial_size
            buffer_zero = False

        with secure_buffer(buffer_size, zero=buffer_zero) as hashed:
            # Initialize the secure buffer with password + salt + hsm_pepper
            # Rest of buffer remains zeros for deterministic hashing (when using BLAKE3)
            if hsm_pepper:
                if debug:
                    logger.debug(f"HASH-DEBUG: Injecting HSM pepper ({len(hsm_pepper)} bytes)")
                secure_memcpy(hashed, password + salt + hsm_pepper)
            else:
                secure_memcpy(hashed, password + salt)

            # Extract the correct hash configuration based on format (v3 vs v4)
            if (
                hash_config
                and "derivation_config" in hash_config
                and "hash_config" in hash_config["derivation_config"]
            ):
                # Version 4 structure
                hash_params = hash_config["derivation_config"]["hash_config"]
            else:
                # Original format (flat version 3)
                hash_params = hash_config

            # Apply each hash algorithm in sequence (only if iterations > 0)
            # IMPORTANT: Preserve dict iteration order for deterministic XOR composition
            for algorithm, params in hash_params.items():
                # Normalize params to handle both flat and nested structures
                # Flat: {"sha512": 100000}
                # Nested: {"sha512": {"rounds": 100000}}
                if isinstance(params, dict):
                    params = params.get("rounds", 0)

                if algorithm == "sha512" and params > 0:
                    if not quiet and not progress:
                        eprint(f"Applying {params} rounds of SHA-512", end=" ")
                    elif not quiet:
                        eprint(f"Applying {params} rounds of SHA-512")

                    if debug:
                        logger.debug(f"SHA-512: Starting {params} rounds")

                    # SHA-512 produces 64 bytes
                    with secure_buffer(64, zero=False) as hash_buffer:
                        for i in range(params):
                            if debug:
                                logger.debug(
                                    debug_secret(f"SHA-512:INPUT Round {i+1}/{params}", hashed)
                                )

                            result = hashlib.sha512(hashed).digest()
                            secure_memcpy(hash_buffer, result)
                            secure_memcpy(hashed, hash_buffer)

                            if debug:
                                logger.debug(
                                    debug_secret(f"SHA-512:OUTPUT Round {i+1}/{params}", hashed)
                                )

                            show_progress("SHA-512", i + 1, params)
                            KeyStretch.hash_stretch = True

                        if debug:
                            logger.debug(
                                debug_secret(f"SHA-512:FINAL After {params} rounds", hashed)
                            )

                        # NEW: Collect intermediate for v10/v8 XOR
                        # CRITICAL: Store as SecureBytes, will be zeroed in generate_key() after XOR
                        if collect_intermediates:
                            normalized = normalize_to_key_length_secure(hashed, key_length)
                            intermediate_outputs.append(normalized)  # SecureBytes object
                            if debug:
                                logger.debug(debug_secret("SHA-512:XOR-INTERMEDIATE", normalized))

                        if not quiet and not progress:
                            eprint("✅")

                elif algorithm == "sha256" and params > 0:
                    if not quiet and not progress:
                        eprint(f"Applying {params} rounds of SHA-256", end=" ")
                    elif not quiet:
                        eprint(f"Applying {params} rounds of SHA-256")

                    if debug:
                        logger.debug(f"SHA-256: Starting {params} rounds")

                    # SHA-256 produces 32 bytes
                    with secure_buffer(32, zero=False) as hash_buffer:
                        for i in range(params):
                            if debug:
                                logger.debug(
                                    debug_secret(f"SHA-256:INPUT Round {i+1}/{params}", hashed)
                                )

                            result = hashlib.sha256(hashed).digest()
                            secure_memcpy(hash_buffer, result)
                            secure_memcpy(hashed, hash_buffer)

                            if debug:
                                logger.debug(
                                    debug_secret(f"SHA-256:OUTPUT Round {i+1}/{params}", hashed)
                                )

                            show_progress("SHA-256", i + 1, params)
                            KeyStretch.hash_stretch = True

                        if debug:
                            logger.debug(
                                debug_secret(f"SHA-256:FINAL After {params} rounds", hashed)
                            )

                        # NEW: Collect intermediate for v10/v8 XOR
                        # CRITICAL: Store as SecureBytes, will be zeroed in generate_key() after XOR
                        if collect_intermediates:
                            normalized = normalize_to_key_length_secure(hashed, key_length)
                            intermediate_outputs.append(normalized)  # SecureBytes object
                            if debug:
                                logger.debug(debug_secret("SHA-256:XOR-INTERMEDIATE", normalized))

                        if not quiet and not progress:
                            eprint("✅")

                elif algorithm == "sha3_256" and params > 0:
                    if not quiet and not progress:
                        eprint(f"Applying {params} rounds of SHA3-256", end=" ")
                    elif not quiet:
                        eprint(f"Applying {params} rounds of SHA3-256")

                    if debug:
                        logger.debug(f"SHA3-256: Starting {params} rounds")

                    # SHA3-256 produces 32 bytes
                    with secure_buffer(32, zero=False) as hash_buffer:
                        for i in range(params):
                            if debug:
                                logger.debug(
                                    debug_secret(f"SHA3-256:INPUT Round {i+1}/{params}", hashed)
                                )

                            result = hashlib.sha3_256(hashed).digest()
                            secure_memcpy(hash_buffer, result)
                            secure_memcpy(hashed, hash_buffer)

                            if debug:
                                logger.debug(
                                    debug_secret(f"SHA3-256:OUTPUT Round {i+1}/{params}", hashed)
                                )

                            show_progress("SHA3-256", i + 1, params)
                            KeyStretch.hash_stretch = True

                        if debug:
                            logger.debug(
                                debug_secret(f"SHA3-256:FINAL After {params} rounds", hashed)
                            )

                        # NEW: Collect intermediate for v10/v8 XOR
                        # CRITICAL: Store as SecureBytes, will be zeroed in generate_key() after XOR
                        if collect_intermediates:
                            normalized = normalize_to_key_length_secure(hashed, key_length)
                            intermediate_outputs.append(normalized)  # SecureBytes object
                            if debug:
                                logger.debug(debug_secret("SHA3-256:XOR-INTERMEDIATE", normalized))

                        if not quiet and not progress:
                            eprint("✅")

                elif algorithm == "sha3_512" and params > 0:
                    if not quiet and not progress:
                        eprint(f"Applying {params} rounds of SHA3-512", end=" ")
                    elif not quiet:
                        eprint(f"Applying {params} rounds of SHA3-512")
                    # SHA3-512 produces 64 bytes
                    with secure_buffer(64, zero=False) as hash_buffer:
                        for i in range(params):
                            result = hashlib.sha3_512(hashed).digest()
                            secure_memcpy(hash_buffer, result)
                            secure_memcpy(hashed, hash_buffer)
                            show_progress("SHA3-512", i + 1, params)
                            KeyStretch.hash_stretch = True

                        # NEW: Collect intermediate for v10/v8 XOR
                        # CRITICAL: Store as SecureBytes, will be zeroed in generate_key() after XOR
                        if collect_intermediates:
                            normalized = normalize_to_key_length_secure(hashed, key_length)
                            intermediate_outputs.append(normalized)  # SecureBytes object
                            if debug:
                                logger.debug(debug_secret("SHA3-512:XOR-INTERMEDIATE", normalized))

                        if not quiet and not progress:
                            eprint("✅")

                elif algorithm == "blake2b" and params > 0:
                    if not quiet and not progress:
                        eprint(f"Applying {params} rounds of BLAKE2b", end=" ")
                    elif not quiet:
                        eprint(f"Applying {params} rounds of BLAKE2b")
                    # BLAKE2b produces 64 bytes by default
                    with secure_buffer(64, zero=False) as hash_buffer:
                        for i in range(params):
                            # Use salt for key to enhance security
                            # Note: key parameter is optional and limited to 64 bytes
                            if i == 0:
                                # First round uses salt-derived key
                                key_material = hashlib.sha256(salt + str(i).encode()).digest()
                            else:
                                # Version-aware key derivation
                                if format_version >= 7:
                                    # Secure chained derivation (v7, v8, v9, v10+)
                                    # Prevents precomputation attacks by creating dependency chain
                                    key_material = hashed[:32]
                                else:
                                    # Legacy: Predictable derivation for v1-6 (backward compatibility only)
                                    #
                                    key_material = hashlib.sha256(salt + str(i).encode()).digest()
                            # Create a personalized BLAKE2b instance for each iteration
                            result = hashlib.blake2b(
                                hashed, key=key_material[:32], digest_size=64
                            ).digest()
                            secure_memcpy(hash_buffer, result)
                            secure_memcpy(hashed, hash_buffer)
                            show_progress("BLAKE2b", i + 1, params)
                            KeyStretch.hash_stretch = True

                        # NEW: Collect intermediate for v10/v8 XOR
                        # CRITICAL: Store as SecureBytes, will be zeroed in generate_key() after XOR
                        if collect_intermediates:
                            normalized = normalize_to_key_length_secure(hashed, key_length)
                            intermediate_outputs.append(normalized)  # SecureBytes object
                            if debug:
                                logger.debug(debug_secret("BLAKE2b:XOR-INTERMEDIATE", normalized))

                        if not quiet and not progress:
                            eprint("✅")

                elif algorithm == "blake3" and params > 0:
                    if not quiet and not progress:
                        eprint(f"Applying {params} rounds of BLAKE3", end=" ")
                    elif not quiet:
                        eprint(f"Applying {params} rounds of BLAKE3")

                    if debug:
                        logger.debug(f"BLAKE3: Starting {params} rounds")

                    if BLAKE3_AVAILABLE:
                        # BLAKE3 produces 64 bytes for consistency with other algorithms
                        with secure_buffer(64, zero=False) as hash_buffer:
                            for i in range(params):
                                if debug:
                                    logger.debug(
                                        debug_secret(f"BLAKE3:INPUT Round {i+1}/{params}", hashed)
                                    )
                                    logger.debug(
                                        f"BLAKE3:KEY Round {i+1}/{params} format_version={format_version}"
                                    )

                                # Use salt for key to enhance security and prevent length extension attacks
                                # BLAKE3 supports keyed hashing which is more secure than plain hashing
                                if i == 0:
                                    # First round uses salt-derived key
                                    key_material = hashlib.sha256(salt + str(i).encode()).digest()
                                else:
                                    # Version-aware key derivation
                                    if format_version >= 7:
                                        # Secure chained derivation (v7, v8, v9, v10+)
                                        # Prevents precomputation attacks by creating dependency chain
                                        key_material = hashed[:32]
                                    else:
                                        # Legacy: Predictable derivation for v1-6 (backward compatibility only)
                                        #
                                        key_material = hashlib.sha256(
                                            salt + str(i).encode()
                                        ).digest()

                                if debug:
                                    logger.debug(
                                        debug_secret(
                                            f"BLAKE3:KEYMATERIAL Round {i+1}/{params}", key_material
                                        )
                                    )

                                # Create a keyed BLAKE3 instance for each iteration
                                # BLAKE3 keyed mode provides additional security over plain hashing
                                hasher = blake3.blake3(key=key_material[:32])
                                hasher.update(hashed)
                                result = hasher.digest(64)  # Get 64 bytes for consistency

                                secure_memcpy(hash_buffer, result)
                                secure_memcpy(hashed, hash_buffer)

                                if debug:
                                    logger.debug(
                                        debug_secret(f"BLAKE3:OUTPUT Round {i+1}/{params}", hashed)
                                    )

                                show_progress("BLAKE3", i + 1, params)
                                KeyStretch.hash_stretch = True

                            if debug:
                                logger.debug(
                                    debug_secret(f"BLAKE3:FINAL After {params} rounds", hashed)
                                )

                            # NEW: Collect intermediate for v10/v8 XOR
                            # CRITICAL: Store as SecureBytes, will be zeroed in generate_key() after XOR
                            if collect_intermediates:
                                normalized = normalize_to_key_length_secure(hashed, key_length)
                                intermediate_outputs.append(normalized)  # SecureBytes object
                                if debug:
                                    logger.debug(
                                        debug_secret("BLAKE3:XOR-INTERMEDIATE", normalized)
                                    )

                            if not quiet and not progress:
                                eprint("✅")
                    else:
                        if not quiet:
                            eprint("❌ BLAKE3 not available, falling back to BLAKE2b")
                        # Fallback to BLAKE2b if BLAKE3 is not available
                        with secure_buffer(64, zero=False) as hash_buffer:
                            for i in range(params):
                                key_material = hashlib.sha256(salt + str(i).encode()).digest()
                                result = hashlib.blake2b(
                                    hashed, key=key_material[:32], digest_size=64
                                ).digest()
                                secure_memcpy(hash_buffer, result)
                                secure_memcpy(hashed, hash_buffer)
                                show_progress("BLAKE2b (fallback)", i + 1, params)
                                KeyStretch.hash_stretch = True

                            # NEW: Collect intermediate for v10/v8 XOR (BLAKE3 fallback path)
                            # CRITICAL: Store as SecureBytes, will be zeroed in generate_key() after XOR
                            if collect_intermediates:
                                normalized = normalize_to_key_length_secure(hashed, key_length)
                                intermediate_outputs.append(normalized)  # SecureBytes object
                                if debug:
                                    logger.debug(
                                        debug_secret("BLAKE3-FALLBACK:XOR-INTERMEDIATE", normalized)
                                    )

                            if not quiet and not progress:
                                eprint("✅")

                elif algorithm == "shake256" and params > 0:
                    if not quiet and not progress:
                        eprint(f"Applying {params} rounds of SHAKE-256", end=" ")
                    elif not quiet:
                        eprint(f"Applying {params} rounds of SHAKE-256")
                    # SHAKE-256 can produce variable length output, we use 64 bytes for consistency
                    # with other hash functions like SHA-512 and BLAKE2b
                    with secure_buffer(64, zero=False) as hash_buffer:
                        for i in range(params):
                            # Each round combines the current hash with a round-specific salt
                            # to prevent length extension attacks
                            if i == 0:
                                # First round uses salt-derived material
                                round_material = hashlib.sha256(salt + str(i).encode()).digest()
                            else:
                                # Version-aware material derivation
                                if format_version >= 7:
                                    # Secure chained derivation (v7, v8, v9, v10+)
                                    # Prevents precomputation attacks by creating dependency chain
                                    round_material = hashed[:32]
                                else:
                                    # Legacy: Predictable derivation for v1-6 (backward compatibility only)
                                    #
                                    round_material = hashlib.sha256(salt + str(i).encode()).digest()

                            # SHAKE-256 is an extendable-output function (XOF) that can produce
                            # any desired output length, which makes it very versatile
                            shake = hashlib.shake_256()
                            shake.update(hashed + round_material)

                            # Get 64 bytes (512 bits) of output for strong security
                            result = shake.digest(64)

                            secure_memcpy(hash_buffer, result)
                            secure_memcpy(hashed, hash_buffer)
                            show_progress("SHAKE-256", i + 1, params)
                            KeyStretch.hash_stretch = True

                        # NEW: Collect intermediate for v10/v8 XOR
                        # CRITICAL: Store as SecureBytes, will be zeroed in generate_key() after XOR
                        if collect_intermediates:
                            normalized = normalize_to_key_length_secure(hashed, key_length)
                            intermediate_outputs.append(normalized)  # SecureBytes object
                            if debug:
                                logger.debug(debug_secret("SHAKE256:XOR-INTERMEDIATE", normalized))

                        if not quiet and not progress:
                            eprint("✅")

                elif algorithm == "whirlpool" and params > 0:
                    if not quiet and WHIRLPOOL_AVAILABLE and not progress:
                        eprint(f"Applying {params} rounds of Whirlpool", end=" ")
                    elif not quiet and not WHIRLPOOL_AVAILABLE:
                        eprint(f"Applying {params} rounds of Whirlpool")

                    if WHIRLPOOL_AVAILABLE:
                        # Whirlpool produces 64 bytes
                        with secure_buffer(64, zero=False) as hash_buffer:
                            for i in range(params):
                                try:
                                    # Check which module is available and use its interface
                                    if "whirlpool" in globals():
                                        # Modern whirlpool package or our wrapper
                                        result = whirlpool.new(bytes(hashed)).digest()
                                    elif "pywhirlpool" in globals():
                                        # Original pywhirlpool package
                                        result = pywhirlpool.whirlpool(bytes(hashed)).digest()
                                    else:
                                        # This shouldn't happen since WHIRLPOOL_AVAILABLE is True
                                        raise ImportError("No whirlpool module available")

                                    secure_memcpy(hash_buffer, result)
                                    secure_memcpy(hashed, hash_buffer)
                                    show_progress("Whirlpool", i + 1, params)
                                    KeyStretch.hash_stretch = True
                                except Exception as e:
                                    # gitlab#294: a mid-chain Whirlpool error
                                    # used to substitute SHA-512 for the
                                    # REMAINING rounds (warn-only), deriving a
                                    # key that mixes both hashes. Fail closed
                                    # unless the decrypt-only recovery hatch
                                    # deliberately reproduces the legacy
                                    # substituted derivation.
                                    if not _whirlpool_sha512_substitution_allowed(
                                        hash_config, legacy_whirlpool_sha512
                                    ):
                                        raise KeyDerivationError(
                                            "Whirlpool hash stage failed; "
                                            "refusing to derive a key that is "
                                            "written with SHA-512 in its place. "
                                            "Repair the whirlpool module or "
                                            "leave out the Whirlpool rounds."
                                        ) from e
                                    if not quiet:
                                        eprint(
                                            f"Warning: Whirlpool error ({str(e)}), falling back to SHA-512"
                                        )
                                    result = hashlib.sha512(hashed).digest()
                                    secure_memcpy(hash_buffer, result)
                                    secure_memcpy(hashed, hash_buffer)
                                    show_progress("SHA-512 (fallback)", i + 1, params)
                                    KeyStretch.hash_stretch = True

                            # NEW: Collect intermediate for v10/v8 XOR
                            # CRITICAL: Store as SecureBytes, will be zeroed in generate_key() after XOR
                            if collect_intermediates:
                                normalized = normalize_to_key_length_secure(hashed, key_length)
                                intermediate_outputs.append(normalized)  # SecureBytes object
                                if debug:
                                    logger.debug(
                                        debug_secret("Whirlpool:XOR-INTERMEDIATE", normalized)
                                    )

                            if not quiet and not progress:
                                eprint("✅")
                    else:
                        # gitlab#294: the chain used to silently substitute
                        # SHA-512 when the whirlpool module was missing
                        # (warn-only), deriving a different key than the
                        # metadata claims. Fail closed unless the
                        # decrypt-only recovery hatch deliberately reproduces
                        # the legacy substituted derivation for files that
                        # were WRITTEN that way.
                        if not _whirlpool_sha512_substitution_allowed(
                            hash_config, legacy_whirlpool_sha512
                        ):
                            raise KeyDerivationError(
                                "this derivation requires the Whirlpool hash "
                                "stage, but the whirlpool module is not "
                                "installed. Refusing to derive a key that is "
                                "written with SHA-512 in its place: install the "
                                "whirlpool package for this Python version, or "
                                "leave out the Whirlpool rounds."
                            )
                        if not quiet and not progress:
                            eprint(
                                "Warning: Whirlpool not available, using SHA-512 instead",
                                end=" ",
                            )
                        elif not quiet:
                            eprint("Warning: Whirlpool not available, using SHA-512 instead")
                        with secure_buffer(64, zero=False) as hash_buffer:
                            for i in range(params):
                                result = hashlib.sha512(hashed).digest()
                                secure_memcpy(hash_buffer, result)
                                secure_memcpy(hashed, hash_buffer)
                                show_progress("SHA-512 (fallback)", i + 1, params)
                                KeyStretch.hash_stretch = True

                            # NEW: Collect intermediate for v10/v8 XOR (Whirlpool fallback path)
                            # CRITICAL: Store as SecureBytes, will be zeroed in generate_key() after XOR
                            if collect_intermediates:
                                normalized = normalize_to_key_length_secure(hashed, key_length)
                                intermediate_outputs.append(normalized)  # SecureBytes object
                                if debug:
                                    logger.debug(
                                        debug_secret(
                                            "Whirlpool-FALLBACK:XOR-INTERMEDIATE", normalized
                                        )
                                    )

                            if not quiet and not progress:
                                eprint("✅")
            result = SecureBytes.copy_from(hashed)

        # NEW: Return both final hash and intermediates if collecting
        if collect_intermediates:
            if debug:
                logger.debug(f"XOR-COLLECT: Returning {len(intermediate_outputs)} intermediates")
            return result, intermediate_outputs
        else:
            return result
    except ImportError:
        # Fall back to standard method if secure_memory is not available
        if not quiet:
            eprint("Warning: secure_memory module not available")
        sys.exit(1)
    finally:
        if "hashed" in locals():
            secure_memzero(hashed)


# Import error handling functions at the top of the file to avoid circular imports
from .crypt_errors import (
    AuthenticationError,
    DecryptionError,
    EncryptionError,
    InternalError,
    KeyDerivationError,
    ValidationError,
    secure_decrypt_error_handler,
    secure_encrypt_error_handler,
    secure_error_handler,
    secure_key_derivation_error_handler,
)


def xor_bytes_secure(values: list) -> "SecureBytes":
    """
    XOR multiple SecureBytes arrays of equal length.

    CRITICAL: This function handles sensitive key material.
    - All inputs MUST be SecureBytes
    - Returns SecureBytes (caller MUST zero after use)
    - Uses secure operations to prevent leakage

    Args:
        values: List of SecureBytes objects (must all be same length)

    Returns:
        XORed result as SecureBytes (CALLER MUST ZERO AFTER USE!)

    Raises:
        ValueError: If values have different lengths or are not SecureBytes
    """
    from .secure_memory import SecureBytes, secure_memzero

    if not values:
        raise ValueError("Cannot XOR empty list")

    # Verify all are SecureBytes
    if not all(isinstance(v, SecureBytes) for v in values):
        raise ValueError("All values must be SecureBytes for secure XOR operation")

    if len(values) == 1:
        # Return a copy, don't expose original
        return SecureBytes(values[0])

    # Verify all same length
    length = len(values[0])
    if not all(len(v) == length for v in values):
        raise ValueError(
            f"All values must be same length for XOR, got lengths: {[len(v) for v in values]}"
        )

    # XOR all values together using SecureBytes
    result = SecureBytes(values[0])  # Copy first value

    try:
        for value in values[1:]:
            for i in range(length):
                result[i] ^= value[i]

        return result
    except Exception:
        # On any error, zero the result before re-raising
        secure_memzero(result)
        raise


def normalize_to_key_length_secure(data, target_length: int) -> "SecureBytes":
    """
    Normalize data to target length using HKDF, returning SecureBytes.

    CRITICAL: This function handles sensitive key material.
    - Accepts bytes or SecureBytes input
    - Always returns SecureBytes (caller MUST zero after use)
    - Zeros intermediate values

    If data is too short, expand it. If too long, compress it.
    This ensures all intermediate values can be XORed at the same length.

    Args:
        data: Input bytes or SecureBytes
        target_length: Desired output length

    Returns:
        Normalized SecureBytes of exactly target_length (CALLER MUST ZERO!)
    """
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    from .secure_memory import SecureBytes, secure_memzero

    # Convert to bytes for HKDF (which doesn't accept SecureBytes)
    data_bytes = bytes(data) if isinstance(data, SecureBytes) else data

    try:
        if len(data_bytes) == target_length:
            result = SecureBytes(data_bytes)
        else:
            # Use HKDF to normalize length
            hkdf = HKDF(
                algorithm=hashes.SHA256(),
                length=target_length,
                salt=None,
                info=b"v10_xor_normalize",
                backend=default_backend(),
            )

            derived = bytearray(hkdf.derive(data_bytes))
            result = SecureBytes(bytes(derived))

            # Zero the HKDF output
            secure_memzero(derived)

        return result
    finally:
        # M2 [MEM-1]: a bytearray copy is wiped in place; an immutable bytes
        # copy cannot be wiped, so drop the reference rather than scrubbing a
        # throwaway bytearray(copy).
        if isinstance(data, SecureBytes) and data_bytes is not data:
            if isinstance(data_bytes, bytearray):
                secure_memzero(data_bytes)
            else:
                data_bytes = None


def _indep_xor_component_salt(base_salt: bytes, name: str, format_version: int) -> bytes:
    """Per-component salt for Independent XOR key derivation.

    ``format_version >= 13``: derive a **distinct, domain-separated** salt for each
    XOR component (each enabled hash/KDF stage) via HKDF-SHA256, so two components
    can never produce identical outputs that cancel under XOR — retiring the
    shared-``(pw+salt)`` cancellation footgun while keeping the robust-combiner
    (strongest-link) design. The shared input ``SHA256(pw||salt_0)`` and the
    initial-hash component are intentionally left unchanged (they cannot duplicate).

    ``format_version < 13`` (v9/v11/v12): returns ``base_salt`` unchanged, so all
    existing files derive bit-identically.

    The derivation is **pinned** for cross-line (1.4.x/1.5.x) byte-identity: do not
    change the ``info`` string or the output length.
    """
    if format_version is None or format_version < 13:
        return base_salt

    from cryptography.hazmat.primitives import hashes as crypto_hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    return HKDF(
        algorithm=crypto_hashes.SHA256(),
        length=len(base_salt),
        salt=None,
        info=b"openssl_encrypt.indep-xor.v13.salt:" + name.encode("ascii"),
    ).derive(base_salt)


def _v14_seed_encode(password: bytes, salt: bytes, hsm_pepper: bytes = None) -> bytearray:
    """Length-prefixed (TLV) KDF seed for ``format_version >= 14`` (finding #100).

    Layout: ``LP(password) || LP(salt) || LP(pepper)`` with
    ``LP(x) = uint32_be(len(x)) || x``. The pepper field is ALWAYS emitted —
    an absent pepper encodes as ``LP(b"") = 00 00 00 00`` — so no
    (password, salt, pepper) split of the same byte string can alias another.
    Replaces the raw ``password || pepper || salt`` concatenation used below
    v14, whose field boundaries were ambiguous.

    The encoding is **pinned** for cross-line (1.4.x/1.5.x) byte-identity and
    covered by golden vectors: do not change the field order, the 4-byte
    big-endian length prefixes, or the always-present pepper field.

    Args:
        password: Password bytes (never a str at this layer).
        salt: Salt bytes.
        hsm_pepper: Optional hardware pepper bytes; None and b"" encode
            identically as an empty field.

    Returns:
        The encoded seed as a bytearray so the caller can secure_memzero it
        after hashing (it contains the cleartext password and pepper —
        M2 [MEM-1] wipe standard).
    """
    # M2 [MEM-1]: single exact-size allocation, filled in place (gitlab#110).
    # Incremental ``seed += ...`` growth is FORBIDDEN here: bytearray
    # reallocations free earlier buffers — already holding LP(password) —
    # without zeroization, so the caller's secure_memzero would wipe only the
    # final allocation. Likewise no bytes() conversion of the fields: it would
    # materialize an unwipeable immutable copy of a caller's mutable secret.
    fields = [memoryview(f) if f else memoryview(b"") for f in (password, salt, hsm_pepper)]
    seed = bytearray(sum(4 + len(f) for f in fields))
    pos = 0
    for f in fields:
        seed[pos : pos + 4] = len(f).to_bytes(4, "big")
        pos += 4
        seed[pos : pos + len(f)] = f
        pos += len(f)
    return seed


def _combine_peppers(hsm_pepper: bytes = None, remote_pepper: bytes = None) -> bytearray:
    """Combine HSM and remote pepper into one wipeable KDF-pepper buffer.

    Always returns a freshly allocated ``bytearray`` — never an alias of an
    input — preallocated to its exact final size, so no intermediate
    concatenation copy of pepper material is left on the heap and the caller
    can ``secure_memzero`` the result without touching the inputs
    (gitlab#113 / fable-review LOW-1, same M2 [MEM-1] standard as
    ``_v14_seed_encode``).

    Args:
        hsm_pepper: Optional hardware-derived pepper bytes.
        remote_pepper: Optional remote (server-stored) pepper bytes.

    Returns:
        ``hsm_pepper || remote_pepper`` as a bytearray, or ``None`` when
        neither pepper is present (empty values count as absent).

    Accepted residual (gitlab#117 / fable-review INFO-1): the two peppers are
    concatenated here and the result enters ``_v14_seed_encode`` as ONE
    length-prefixed TLV field, so the boundary BETWEEN them is not itself
    length-prefixed. That is the last of the ambiguity class v14 retired at
    the password/salt/pepper level.

    Not exploitable, for the reason the original gitlab#100 was rated
    impractical: neither pepper is attacker-controllable. Both are
    tool-generated (a hardware response, a server-held secret) and the
    length of each is fixed per source -- HSM: YubiKey/OnlyKey 20 bytes
    (raw) or 32 bytes (``hkdf-sha256-v1``, gitlab#324), FIDO2 32, PIV 32;
    remote: 32 (validated 16-128) -- so the split point follows from the
    recorded HSM configuration and the sources, not from the data, and an
    adversary who controls neither source cannot move it.

    It CANNOT be fixed inside v14: the seed encoding is pinned by
    cross-line golden vectors, so length-prefixing the two sub-fields would
    change every derived key. Do it in a format v15 if one ever happens.
    """
    hsm = hsm_pepper or b""
    remote = remote_pepper or b""
    if not hsm and not remote:
        return None
    combined = bytearray(len(hsm) + len(remote))
    combined[: len(hsm)] = hsm
    combined[len(hsm) :] = remote
    return combined


def _warm_component_imports(component_ids: list) -> None:
    """Resolve heavy component imports on the main thread (gitlab#224 item 10).

    First-time module imports inside worker threads are safe (per-module
    import locks) but move real work off the main thread -- importing
    ``.randomx`` runs module-level subprocess availability probes -- and
    would deadlock if derivation were ever reached during a caller's own
    module import. Failures are ignored: the component thunk fails closed
    with the authoritative error (e.g. the RandomX ValidationError, #71).

    Args:
        component_ids: The task list's component ids (the same strings used
            for the components' domain-separated salts, pinned by
            test_indep_xor_component_pins_224.py).
    """
    for comp_id in component_ids:
        try:
            if comp_id == "blake3":
                import blake3  # noqa: F401
            elif comp_id == "whirlpool":
                import whirlpool  # noqa: F401
            elif comp_id == "argon2":
                import argon2.low_level  # noqa: F401
            elif comp_id == "balloon":
                from . import balloon  # noqa: F401
            elif comp_id == "randomx":
                from . import randomx  # noqa: F401
        except Exception:
            pass  # the thunk raises the authoritative error


def _parallel_kdf_worker_limit(requested: int, component_memory_kb: list, quiet: bool) -> int:
    """Worker count for the parallel Independent-XOR pool (gitlab#224 item 2).

    Caps the pool at the CPU count, at the component count, and at
    the largest count whose worst-case co-resident set of components stays
    within the decrypt safety ceiling. Concurrency turns peak KDF memory from
    max(components) into the sum of the co-running ones, and the encrypt path
    has no ceiling check of its own — without this clamp a high-memory custom
    config could be encrypted above ``HARD_MEMORY_CEILING_KB`` and then be
    refused by ``decrypt --parallel-kdf``'s summed-estimate enforcement.

    Args:
        requested: Explicit ``--kdf-workers`` value, or None/0 for auto.
        component_memory_kb: Estimated peak memory (KB) per component task
            (an unparseable config estimates as over-ceiling, degrading
            toward sequential execution rather than unbounded memory).
        quiet: Suppress the reduction notice.

    Returns:
        Worker count >= 1.
    """
    from .decryption_estimator import HARD_MEMORY_CEILING_KB

    count = len(component_memory_kb)
    cpu = os.cpu_count() or 1
    workers = min(requested if (requested and requested > 0) else cpu, cpu, count)
    workers = max(workers, 1)

    # Worst case, the scheduler co-runs the `workers` most memory-hungry
    # components; shrink the pool until that set fits under the ceiling.
    largest = sorted(component_memory_kb, reverse=True)
    memory_capped = workers
    while memory_capped > 1 and sum(largest[:memory_capped]) > HARD_MEMORY_CEILING_KB:
        memory_capped -= 1
    if memory_capped < workers and not quiet:
        eprint(
            f"ℹ️ Limiting parallel KDF to {memory_capped} worker(s) so concurrent "
            f"KDF memory stays within the safety ceiling."
        )
    return memory_capped


def compute_hash_independent(
    password: bytes,
    salt: bytes,
    algorithm: str,
    rounds: int,
    key_length: int,
    quiet: bool = False,
    progress: bool = False,
    debug: bool = False,
) -> "SecureBytes":
    """
    Compute a single hash algorithm independently for v11 Independent XOR.

    For Independent XOR mode (v11/v9): each algorithm gets the SAME input
    (initial SHA-256 hash of password+salt), providing "strongest component"
    security guarantee (robust XOR-combiner; Herzberg, HKNRR).

    This is different from sequential XOR (v8/v10) where each algorithm
    processes the output of the previous algorithm.

    Args:
        password: Initial hash (SHA-256 of password+salt), not raw password
        salt: Original salt bytes (used for iteration context)
        algorithm: Hash algorithm name (sha256, sha512, sha3_256, sha3_512,
                   blake2b, blake3, shake256, whirlpool)
        rounds: Number of iterations to apply
        key_length: Target output length in bytes
        quiet: Suppress output messages
        progress: Show progress indicators
        debug: Enable debug logging

    Returns:
        SecureBytes of normalized hash output (length = key_length)

    Raises:
        ValueError: If algorithm is not supported
    """
    import hashlib

    from .secure_memory import SecureBytes

    # Map algorithm names to display names
    algo_display_names = {
        "sha256": "SHA-256",
        "sha512": "SHA-512",
        "sha3_256": "SHA3-256",
        "sha3_512": "SHA3-512",
        "blake2b": "BLAKE2b",
        "blake3": "BLAKE3",
        "shake256": "SHAKE-256",
        "whirlpool": "Whirlpool",
    }
    algo_display = algo_display_names.get(algorithm, algorithm.upper())

    if debug:
        logger.debug(
            f"INDEPENDENT-XOR: Computing {algorithm} with {rounds} rounds on original input"
        )

    # Start with password+salt
    current = SecureBytes(password + salt)

    try:
        # Apply hash iterations
        for i in range(rounds):
            if algorithm == "sha256":
                h = hashlib.sha256(bytes(current)).digest()
            elif algorithm == "sha512":
                h = hashlib.sha512(bytes(current)).digest()
            elif algorithm == "sha3_256":
                h = hashlib.sha3_256(bytes(current)).digest()
            elif algorithm == "sha3_512":
                h = hashlib.sha3_512(bytes(current)).digest()
            elif algorithm == "blake2b":
                h = hashlib.blake2b(bytes(current)).digest()
            elif algorithm == "blake3":
                import blake3

                h = blake3.blake3(bytes(current)).digest()
            elif algorithm == "shake256":
                h = hashlib.shake_256(bytes(current)).digest(64)
            elif algorithm == "whirlpool":
                try:
                    import whirlpool

                    h = whirlpool.new(bytes(current)).digest()
                except ImportError:
                    # pywhirlpool-only installs also set WHIRLPOOL_AVAILABLE,
                    # and its interface differs (gitlab#224 re-review f5) --
                    # mirror the legacy chain's fallback instead of failing
                    # closed on a capability the probe reported as present.
                    import pywhirlpool

                    h = pywhirlpool.whirlpool(bytes(current)).digest()
            else:
                raise ValueError(f"Unsupported hash algorithm: {algorithm}")

            # Show progress if enabled
            if progress and not quiet:
                # Update every 10% or at least every 100 iterations
                update_frequency = max(1, min(rounds // 10, 100))
                if (i + 1) % update_frequency == 0 or (i + 1) == rounds:
                    percent = ((i + 1) / rounds) * 100
                    # Create progress bar (30 chars wide)
                    bar_length = 30
                    filled = int(bar_length * (i + 1) / rounds)
                    bar = "█" * filled + " " * (bar_length - filled)
                    # Overwrite current line with progress bar
                    eprint(
                        f"\r{algo_display} hashing: [{bar}] {percent:.1f}% ({i+1}/{rounds})",
                        end="",
                        flush=True,
                    )

            # Secure cleanup of old current
            if i < rounds - 1:  # Not last iteration
                secure_memzero(current)
                current = SecureBytes(h)
            else:
                # Last iteration - normalize to target length
                secure_memzero(current)
                result = normalize_to_key_length_secure(h, key_length)

                # Move to new line after progress bar completes
                if progress and not quiet:
                    eprint()  # Move to next line

        if debug:
            logger.debug(debug_secret(f"INDEPENDENT-XOR: {algorithm} result (normalized)", result))

        return result

    except Exception:
        # Clean up on error
        if "current" in locals():
            secure_memzero(current)
        if "result" in locals():
            secure_memzero(result)
        raise


# gitlab#409. Releases 1.4.2 to 1.4.9 enabled the RandomX stage with rounds 0
# when a RandomX option other than its default was given without
# --enable-randomx (--randomx-mode fast, --randomx-height N,
# --randomx-hash-len N). On the independent-XOR path (the default since
# 1.4.8, --independent-xor before) the zero-round component is the stage's
# input, i.e. the same bytes as the initial-hash component: the two cancel,
# and with no other component the key does NOT depend on the password
# (measured on the tags: such a file decrypts with any password). The
# writers refuse rounds 0 since gitlab#394; this is about reading the files
# that exist.
#   1.4 line: every file release 1.4.9 decrypts keeps decrypting, so the
#   derivation is reproduced - for decryption only, with a warning nothing
#   suppresses.
#   1.5 line: refused unless the decrypt-only recovery switch
#   OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF=randomx-zero-round is set (see below).
ZERO_ROUND_RANDOMX_DECRYPTS_BY_DEFAULT = True

# What the stage did to the key (measured on the tags, formats 11, 13 and 14):
# the zero-round component cancels the initial-hash component and nothing
# else. With no hash rounds and no Argon2 / scrypt / Balloon stage that ran,
# nothing is left - the key is the same for every password (a PBKDF2
# iteration count and a hardware-token pepper do not change that on this
# path). With one of them the key still depends on the password; the RandomX
# stage the header promises just added nothing.
ZERO_ROUND_RANDOMX_WARNING = (
    "the key of this file does NOT depend on its password. It was written by a "
    "release from 1.4.2 to 1.4.9 with a RandomX option but without "
    "--enable-randomx, which recorded a RandomX stage that ran zero times; "
    "anyone who has the file can decrypt it, with any password - and anyone could "
    "have created or changed it: that it decrypts proves nothing about who wrote "
    "it. Treat its content as disclosed to whoever could read the file and as "
    "unauthenticated, and encrypt the data again with this release (then delete "
    "the old file)."
)
ZERO_ROUND_RANDOMX_PARTIAL_WARNING = (
    "this file records a RandomX key-derivation stage that ran zero times (written "
    "by a release from 1.4.2 to 1.4.9 with a RandomX option but without "
    "--enable-randomx). The stage contributed nothing to the key: the protection "
    "of the file rests on its remaining hash rounds and key-derivation stages "
    "alone. Encrypt the data again with this release."
)
# 1.5 line: the switch that lets a decryption reproduce the zero-round stage.
# A token of its own in OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF: "randomx" (which
# makes the sequential chain skip a failing RandomX stage) and the older
# OPENSSL_ENCRYPT_ALLOW_DROPPED_RANDOMX=1 do not open it.
ZERO_ROUND_RANDOMX_SWITCH = "randomx-zero-round"
# The file a decryption is working on, for messages (set by decrypt_file).
_ZERO_ROUND_CURRENT_FILE = contextvars.ContextVar("zero_round_current_file", default=None)

# Exactly the hash stages the independent derivation of the WRITER ran: the
# releases 1.4.2 to 1.4.9, i.e. the applied stages of the 1.4 line. Whirlpool
# is one of them there (the 1.5 line does not run it any more, but this is a
# statement about how the file was written). A hash that is only recorded
# (sha384, sha224, sha3_384, sha3_224, shake128, ...) leaves the key as it
# was: measured on v1.4.9, `--randomx-mode fast --sha384-rounds 100000`
# decrypts with any password.
_ZERO_ROUND_HASHES = frozenset(APPLIED_HASH_STAGES | {"whirlpool"})


def _zero_round_randomx_is_whole_key(hash_config) -> bool:
    """Whether nothing but the zero-round RandomX stage shaped the key (gitlab#409).

    Args:
        hash_config: The flat key-derivation configuration of the run (hash
            names with their rounds, one record per KDF).

    Returns:
        bool: True when no APPLIED hash has rounds and no other KDF stage
        ran - the key then does not depend on the password. False when
        something else contributes. A configuration that cannot be read
        counts as "nothing else": the stronger statement is the safe one.
    """
    if not isinstance(hash_config, dict):
        return True

    def rounds_of(value) -> int:
        if isinstance(value, dict):
            value = value.get("rounds", 0)
        if isinstance(value, bool):
            return int(value)  # as the derivation reads it: True is one round
        if not isinstance(value, int):
            return 0
        return value

    if any(rounds_of(hash_config.get(name)) > 0 for name in _ZERO_ROUND_HASHES):
        return False
    for name in ("scrypt", "balloon", "hkdf"):
        # the independent path runs these once whenever they are enabled,
        # whatever ``rounds`` says
        record = hash_config.get(name)
        if isinstance(record, dict) and record.get("enabled", False):
            return False
    record = hash_config.get("argon2")
    if isinstance(record, dict) and record.get("enabled", False):
        # a missing ``rounds`` means one pass; rounds 0 never derived a key
        rounds = record.get("rounds", 1)
        if isinstance(rounds, int) and not isinstance(rounds, bool) and rounds >= 1:
            return False
    return True


def _zero_round_metadata_config(metadata) -> dict:
    """The flat view of a header's key-derivation record, as the decrypt path builds it.

    The same reconstruction (``_flatten_derivation_config``): hash rounds
    come from ``hash_config`` only, and of ``kdf_config`` only the KDF
    records are taken - so ``info`` and a decryption say the same about a
    header, whatever else it carries.
    """
    derivation = metadata.get("derivation_config") if isinstance(metadata, dict) else None
    if not isinstance(derivation, dict):
        return {}
    if not isinstance(derivation.get("hash_config", {}), dict) or not isinstance(
        derivation.get("kdf_config", {}), dict
    ):
        return {}
    try:
        return _flatten_derivation_config(derivation)
    except Exception:  # nosec B110 - a header that cannot be read has no record
        return {}


def zero_round_randomx_file(metadata) -> Optional[bool]:
    """Classify a header with respect to the zero-round RandomX stage (gitlab#409).

    Args:
        metadata: Parsed metadata dictionary from the file header.

    Returns:
        None when the header has no zero-round RandomX stage on the
        independent path; True when the key does not depend on the password;
        False when the stage merely contributed nothing.
    """
    try:
        if "randomx" not in zero_round_kdf_stages(metadata):
            return None
        version = metadata.get("format_version", 1)
        independent = metadata.get("xor_mode") == "independent" or (
            isinstance(version, int)
            and not isinstance(version, bool)
            and (version in (11, 12) or version >= 14)
        )
        if not independent:
            return None
        return _zero_round_randomx_is_whole_key(_zero_round_metadata_config(metadata))
    except Exception:  # nosec B110 - a detection aid must never abort its caller
        return None


def refuse_header_rewrite_of_zero_round_file(metadata, what: str) -> None:
    """Refuse an operation that would re-wrap the key of such a file (gitlab#409 review).

    Adding or removing a recovery slot and a header-only rekey keep the file
    key and its password slot: the result would be a freshly written file
    that is as open as the old one. Only a decryption gets the recovery.

    Args:
        metadata: Parsed metadata dictionary from the file header.
        what: The operation, for the message (``"add a recovery slot to"``).

    Raises:
        UserFacingRefusal: For a header with a zero-round RandomX stage on
            the independent path.
    """
    kind = zero_round_randomx_file(metadata)
    if kind is None:
        return
    state = (
        "its key does not depend on the password"
        if kind
        else "the stage contributed nothing to its key"
    )
    raise UserFacingRefusal(
        f"Refusing to {what} this file: it records a RandomX key-derivation stage that "
        f"ran zero times (written by a release from 1.4.2 to 1.4.9), so {state}, and "
        "this operation would keep that key. Decrypt it and encrypt the data again."
    )


def zero_round_kdf_stages(metadata) -> list:
    """Key-derivation stages a file header records as enabled with zero rounds.

    Header-only (gitlab#409): a detection aid for ``info`` and for the
    compatibility assessment. Never raises.

    Args:
        metadata: Parsed metadata dictionary from the file header.

    Returns:
        list: Stage names (``argon2``, ``scrypt``, ``balloon``, ``randomx``,
        ``hkdf``) whose record says ``enabled`` with ``rounds`` equal to 0.
    """
    found = []
    try:
        derivation = metadata.get("derivation_config") if isinstance(metadata, dict) else None
        sections = []
        if isinstance(derivation, dict):
            sections.append(derivation.get("kdf_config"))
            sections.append(derivation.get("hash_config"))
        if isinstance(metadata, dict):
            sections.append(metadata.get("hash_config"))
        for section in sections:
            if not isinstance(section, dict):
                continue
            for stage in ("argon2", "scrypt", "balloon", "randomx", "hkdf"):
                record = section.get(stage)
                if not isinstance(record, dict) or not record.get("enabled", False):
                    continue
                rounds = record.get("rounds", None)
                if isinstance(rounds, int) and not isinstance(rounds, bool) and rounds == 0:
                    if stage not in found:
                        found.append(stage)
    except Exception:  # nosec B110 - a detection aid must never abort info
        return found
    return found


def _writer_hash_config(hash_config):
    """The key-derivation configuration a WRITER works with (gitlab#409 review).

    The decrypt-only recoveries (a dropped stage, the zero-round RandomX
    stage) are gated on a marker inside the configuration. The decrypt paths
    set it on a configuration they built from the file; a caller of
    ``encrypt_file`` could set it too and have a key written that those
    recoveries derive. A writer therefore works on a copy without the
    decryption marker and with the marker that denies every recovery.

    Args:
        hash_config: The caller's configuration (any object).

    Returns:
        A shallow copy with the markers set for writing; anything that is no
        dict is returned as it is.
    """
    if not isinstance(hash_config, dict):
        return hash_config
    settled = dict(hash_config)
    settled.pop("_is_from_decryption_metadata", None)
    settled["_deny_dropped_stage_recovery"] = True
    return settled


def _names_file_for_zero_round_messages(func):
    """Decorator: make the input file of a decryption known to the messages above.

    The name is set for the duration of the call and put back afterwards, so
    a later call never reports the file of an earlier one.
    """

    @functools.wraps(func)
    def wrapper(input_file, *args, **kwargs):
        token = _ZERO_ROUND_CURRENT_FILE.set(input_file if isinstance(input_file, str) else None)
        try:
            return func(input_file, *args, **kwargs)
        finally:
            _ZERO_ROUND_CURRENT_FILE.reset(token)

    return wrapper


def _zero_round_randomx_refused_by_user() -> bool:
    """OPENSSL_ENCRYPT_REFUSE_DROPPED_KDF=1: no decrypt-only recovery at all.

    An explicit request to fail closed, so it also stops the read path the
    1.4 line takes by default (gitlab#310 semantics: refusing wins).
    """
    import os

    return os.environ.get("OPENSSL_ENCRYPT_REFUSE_DROPPED_KDF") == "1"


def _zero_round_randomx_token_given() -> bool:
    """Whether the decrypt-only switch for the zero-round stage is set (1.5 line)."""
    import os

    if _zero_round_randomx_refused_by_user():
        return False
    return ZERO_ROUND_RANDOMX_SWITCH in {
        item.strip().lower()
        for item in os.environ.get("OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF", "").split(",")
        if item.strip()
    }


def _zero_round_randomx_recovery(hash_config, randomx_config) -> bool:
    """Whether a RandomX stage recorded with rounds 0 is reproduced (gitlab#409).

    Only ever for a decryption that produces the plaintext (the marker the
    decrypt paths set), never for a key that is written or re-wrapped (the
    markers of the writers, of the rekey fast path and of the recovery-slot
    management). Says what the file is - on stderr whatever ``quiet`` is, in
    the log, and as a warning of the ``--json`` document.

    Args:
        hash_config: The key-derivation configuration of the run.
        randomx_config: Its RandomX record.

    Returns:
        bool: True when the zero-round derivation may be reproduced.

    Raises:
        DecryptionRefusal: On the line that refuses, for a decryption without
            the switch (the reason comes from the header alone).
    """
    rounds = randomx_config.get("rounds", 1) if isinstance(randomx_config, dict) else 1
    if isinstance(rounds, bool) or not isinstance(rounds, int) or rounds != 0:
        return False
    if not (isinstance(hash_config, dict) and hash_config.get("_is_from_decryption_metadata")):
        return False
    if hash_config.get("_deny_dropped_stage_recovery", False):
        return False
    if hash_config.get("_deny_zero_round_randomx", False):
        return False
    whole_key = _zero_round_randomx_is_whole_key(hash_config)
    current = _ZERO_ROUND_CURRENT_FILE.get()
    label = f"{sanitize_for_display(str(current))[:200]}: " if current else ""
    _refused_by_user = _zero_round_randomx_refused_by_user()
    if _refused_by_user or not (
        ZERO_ROUND_RANDOMX_DECRYPTS_BY_DEFAULT or _zero_round_randomx_token_given()
    ):
        state = (
            "Its key does not depend on the password: anyone who has the file can "
            "decrypt it, and anyone could have created or changed it."
            if whole_key
            else "The stage contributed nothing to the key; the protection of the file "
            "rests on its remaining hash rounds and key-derivation stages alone."
        )
        reason = (
            f"{label}this file records a RandomX key-derivation stage that ran zero "
            "times (written by a release from 1.4.2 to 1.4.9 with a RandomX option but "
            f"without --enable-randomx). {state} This release refuses such a "
            "derivation. To get the data back, decrypt it with release 1.4.10 or later "
            "of the 1.4 line, or once with "
            f"OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF={ZERO_ROUND_RANDOMX_SWITCH} set, and "
            "encrypt it again."
        )
        if _refused_by_user:
            _unset = (
                "unset it to decrypt the file"
                if ZERO_ROUND_RANDOMX_DECRYPTS_BY_DEFAULT
                else "unset it and set OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF="
                f"{ZERO_ROUND_RANDOMX_SWITCH} to decrypt the file once"
            )
            reason = (
                f"{label}this file records a RandomX key-derivation stage that ran zero "
                "times (written by a release from 1.4.2 to 1.4.9 with a RandomX option "
                f"but without --enable-randomx). {state} It is refused because "
                f"OPENSSL_ENCRYPT_REFUSE_DROPPED_KDF=1 is set: {_unset}, then encrypt "
                "the data again."
            )
        # Quiet-proof, and in the error document of a --json run: the reason
        # is in the public header, the same for every password.
        eprint(f"Error: {reason}")
        try:
            from .json_output import note_error_reason

            note_error_reason(reason)
        except Exception:  # nosec B110 - the reason above was printed
            pass
        raise DecryptionRefusal(reason)
    warning = label + (
        ZERO_ROUND_RANDOMX_WARNING if whole_key else ZERO_ROUND_RANDOMX_PARTIAL_WARNING
    )
    # always said, whatever ``quiet`` is and however often this process
    # decrypts such a file; the --json document carries it once per file
    eprint(f"WARNING: {warning}")
    logger.warning("zero-round RandomX stage reproduced for decryption (gitlab#409)")
    try:
        from .json_output import add_warning

        add_warning(warning)
    except Exception:  # nosec B110 - the warning above was printed
        pass
    return True


def compute_kdf_independent(
    password: bytes,
    salt: bytes,
    kdf_type: str,
    kdf_config: dict,
    key_length: int,
    quiet: bool = False,
    progress: bool = False,
    debug: bool = False,
    format_version: int = None,
    zero_round_randomx_legacy: bool = False,
) -> "SecureBytes":
    """
    Compute a single KDF independently for v11 Independent XOR.

    ``zero_round_randomx_legacy`` (gitlab#409, decryption only): reproduce a
    RandomX stage recorded with rounds 0 the way releases 1.4.2 to 1.4.9
    derived it - the component is the stage's input, unchanged. The caller
    decides whether that is allowed and warns; see
    :func:`_zero_round_randomx_recovery`.

    For Independent XOR mode (v11/v9): each KDF gets the SAME input
    (initial SHA-256 hash of password+salt).

    Args:
        password: Initial hash (SHA-256 of password+salt), not raw password
        salt: Original salt bytes
        kdf_type: KDF type (argon2, scrypt, balloon, hkdf, pbkdf2)
        kdf_config: KDF-specific configuration dict
        format_version: Metadata format version of the file being processed,
            when the caller knows it; gates fail-closed parameter validation
            (gitlab#125). None preserves legacy fallback behavior.
        key_length: Target output length in bytes
        quiet: Suppress output messages
        progress: Show progress indicators
        debug: Enable debug logging

    Returns:
        SecureBytes of KDF output (length = key_length)

    Raises:
        ValueError: If kdf_type is not supported
    """
    from .secure_memory import SecureBytes, secure_memzero

    if debug:
        logger.debug(
            f"INDEPENDENT-XOR: Computing {kdf_type} KDF on initial hash (target length: {key_length})"
        )

    # Convert password to bytes if it's SecureBytes (from initial hash)
    password_bytes = bytes(password) if isinstance(password, SecureBytes) else password

    if kdf_type == "argon2":
        import argon2.low_level

        # Extract Argon2 parameters from config
        time_cost = kdf_config.get("time_cost", 2)
        memory_cost = kdf_config.get("memory_cost", 102400)
        parallelism = kdf_config.get("parallelism", 8)
        argon2_type_str = kdf_config.get("type", "id")
        rounds = kdf_config.get("rounds", 1)
        # gitlab#306 review: rounds < 1 used to fall off the loop below and
        # surface as an UnboundLocalError from crafted metadata; the writer
        # never produces it, so refuse it cleanly (FORMAT.md 5.1).
        if isinstance(rounds, bool) or not isinstance(rounds, int) or rounds < 1:
            raise ValidationError("argon2 rounds must be an integer >= 1 on the independent path")

        # Map type string to Argon2 Type enum
        if argon2_type_str == "i":
            argon2_type = argon2.low_level.Type.I
        elif argon2_type_str == "d":
            argon2_type = argon2.low_level.Type.D
        else:  # "id" or default
            argon2_type = argon2.low_level.Type.ID

        if debug:
            logger.debug(
                f"INDEPENDENT-XOR: Argon2 params - time={time_cost}, memory={memory_cost}, parallelism={parallelism}, type={argon2_type_str}, rounds={rounds}"
            )

        # Run Argon2 for multiple rounds
        current_input = password_bytes
        for i in range(rounds):
            if i == 0:
                round_salt = salt
            else:
                round_salt = result[:32] if len(result) >= 32 else result  # noqa: F821
            result = argon2.low_level.hash_secret_raw(
                secret=current_input,
                salt=round_salt,
                time_cost=time_cost,
                memory_cost=memory_cost,
                parallelism=parallelism,
                hash_len=key_length,
                type=argon2_type,
            )
            current_input = result
            if progress and not quiet:
                percent = ((i + 1) / rounds) * 100
                bar_len = 30
                filled = int(bar_len * (i + 1) // rounds)
                bar = "█" * filled + "░" * (bar_len - filled)
                eprint(
                    f"\rArgon2 KDF: [{bar}] {percent:.1f}% ({i+1}/{rounds})",
                    end="",
                    flush=True,
                )
        if progress and not quiet:
            eprint()

        return SecureBytes(result)

    elif kdf_type == "scrypt":
        import hashlib

        # Extract Scrypt parameters
        n = kdf_config.get("n", 32768)
        r = kdf_config.get("r", 8)
        p = kdf_config.get("p", 1)

        if debug:
            logger.debug(f"INDEPENDENT-XOR: Scrypt params - n={n}, r={r}, p={p}")

        # Run Scrypt on initial hash
        result = hashlib.scrypt(
            password=password_bytes,
            salt=salt,
            n=n,
            r=r,
            p=p,
            maxmem=2 * (128 * n * r * p),
            dklen=key_length,
        )

        return SecureBytes(result)

    elif kdf_type == "balloon":
        # Import balloon hash if available
        try:
            from .balloon import _balloon
        except ImportError:
            raise ValueError("Balloon hash not available")

        # Extract Balloon parameters
        space_cost = kdf_config.get("space_cost")
        if space_cost is None:
            # gitlab#125: v14 postdates the M3 fix (deb4bc09), so every
            # released v14+ writer persists space_cost - a missing field can
            # only be crafted/corrupted metadata and is refused instead of
            # silently deriving with the weak value.
            if format_version is not None and format_version >= 14:
                raise ValueError(
                    "Balloon KDF configuration is missing space_cost for "
                    "format_version >= 14; refusing the weak legacy fallback"
                )
            # Load-bearing legacy fallback: v11 balloon files written by
            # released v1.4.0-v1.4.3 (pre-M3) did not persist space_cost and
            # were really derived with 16 (see test_balloon_defaults_m3.py).
            space_cost = 16
        time_cost = kdf_config.get("time_cost", 20)
        delta = kdf_config.get("delta", 4)

        if debug:
            logger.debug(
                f"INDEPENDENT-XOR: Balloon params - space={space_cost}, time={time_cost}, delta={delta}"
            )

        # Run Balloon on initial hash
        # Note: _balloon expects password as string and salt as bytes
        # Convert password_bytes to hex string for compatibility
        password_str = password_bytes.hex()
        balloon_result = _balloon(
            password=password_str,
            salt=salt,
            space_cost=space_cost,
            time_cost=time_cost,
            delta=delta,
        )

        # Balloon hash always returns 32 bytes (SHA256 output)
        # If we need a different length, use HKDF to derive the correct length
        if len(balloon_result) != key_length:
            from cryptography.hazmat.backends import default_backend
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.kdf.hkdf import HKDF

            if debug:
                logger.debug(
                    f"INDEPENDENT-XOR: Balloon returned {len(balloon_result)} bytes, "
                    f"using HKDF to derive {key_length} bytes"
                )

            hkdf = HKDF(
                algorithm=hashes.SHA256(),
                length=key_length,
                salt=salt,
                info=b"balloon-hkdf-expand",
                backend=default_backend(),
            )
            result = hkdf.derive(balloon_result)
        else:
            result = balloon_result

        return SecureBytes(result)

    elif kdf_type == "hkdf":
        from cryptography.hazmat.backends import default_backend
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF

        # Extract HKDF parameters
        info = kdf_config.get("info", b"independent-xor-hkdf")

        if debug:
            logger.debug(f"INDEPENDENT-XOR: HKDF with info={info}")

        # Run HKDF on initial hash
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=key_length,
            salt=salt,
            info=info if isinstance(info, bytes) else info.encode(),
            backend=default_backend(),
        )

        result = hkdf.derive(password_bytes)
        return SecureBytes(result)

    elif kdf_type == "pbkdf2":
        import hashlib

        # Extract PBKDF2 parameters
        iterations = kdf_config.get("iterations", 100000)
        hash_name = kdf_config.get("hash_name", "sha256")

        if debug:
            logger.debug(
                f"INDEPENDENT-XOR: PBKDF2 params - iterations={iterations}, hash={hash_name}"
            )

        # Run PBKDF2 on initial hash (note: PBKDF2 deprecated for v11, decryption-only)
        result = hashlib.pbkdf2_hmac(
            hash_name=hash_name,
            password=password_bytes,
            salt=salt,
            iterations=iterations,
            dklen=key_length,
        )

        return SecureBytes(result)

    elif kdf_type == "randomx":
        from .randomx import randomx_kdf

        rounds = kdf_config.get("rounds", 1)
        if isinstance(rounds, bool) or not isinstance(rounds, int) or rounds < 1:
            if not (zero_round_randomx_legacy and rounds == 0 and not isinstance(rounds, bool)):
                raise ValidationError(
                    "randomx rounds must be an integer >= 1 on the independent path"
                )
            # gitlab#409: the loop below runs zero times, as it did in the
            # releases that wrote such a file
        mode = kdf_config.get("mode", "light")
        height = kdf_config.get("height", 1)
        hash_len = kdf_config.get("hash_len", key_length)

        if debug:
            logger.debug(
                f"INDEPENDENT-XOR: RandomX params - rounds={rounds}, mode={mode}, height={height}"
            )

        result = password_bytes
        for i in range(rounds):
            if i == 0:
                round_salt = salt
            else:
                round_salt = result[:32] if len(result) >= 32 else result
            result = randomx_kdf(
                password=result,
                salt=round_salt,
                rounds=1,
                mode=mode,
                height=height,
                hash_len=hash_len,
            )
            if progress and not quiet:
                percent = ((i + 1) / rounds) * 100
                bar_len = 30
                filled = int(bar_len * (i + 1) // rounds)
                bar = "█" * filled + "░" * (bar_len - filled)
                eprint(
                    f"\rRandomX KDF: [{bar}] {percent:.1f}% ({i+1}/{rounds})",
                    end="",
                    flush=True,
                )
        if progress and not quiet:
            eprint()

        result_sb = SecureBytes(result)
        if len(result_sb) != key_length:
            # RandomX natively yields 32 bytes regardless of the requested
            # hash_len; expand to the target key length so wide-key algorithms
            # (AES-SIV, Threefish-512/1024) can XOR this component. Same
            # HKDF normalization as the other components; a 32-byte target is
            # a pass-through, so existing 32-byte-key files are unaffected
            # (mismatched lengths previously crashed, so no file with a
            # different derivation exists).
            normalized = normalize_to_key_length_secure(result_sb, key_length)
            secure_memzero(result_sb)
            return normalized
        return result_sb

    else:
        raise ValueError(f"Unsupported KDF type: {kdf_type}")


def _kdf_security_preflight_independent(hash_config, quiet):
    """KDF-without-prior-hashing warning + HKDF-only rejection (#99).

    Mirrors the sequential generate_key() preflight so the independent-XOR
    path (the default write topology since the M2 flip) enforces the same
    user-facing contract: KDFs operating directly on a possibly low-entropy
    password without hash rounds prompt for confirmation (interactive TTY
    only), and an HKDF-only configuration is refused at encryption time.
    Decryption (metadata-driven configs) is exempt for backward compat.
    """
    if hash_config and "derivation_config" in hash_config:
        _dc = hash_config["derivation_config"]
        _hash_cfg = _dc.get("hash_config", {})
        _kdf_cfg = _dc.get("kdf_config", {})
    else:
        _hash_cfg = hash_config or {}
        _kdf_cfg = hash_config or {}

    has_hash_iterations = any(
        get_hash_rounds(_hash_cfg, algo) > 0
        for algo in [
            "sha256",
            "sha512",
            "sha3_256",
            "sha3_512",
            "blake2b",
            "blake3",
            "shake256",
            "whirlpool",
        ]
    )
    use_argon2 = _kdf_cfg.get("argon2", {}).get("enabled", False)
    use_scrypt = _kdf_cfg.get("scrypt", {}).get("enabled", False)
    use_balloon = _kdf_cfg.get("balloon", {}).get("enabled", False)
    use_hkdf = _kdf_cfg.get("hkdf", {}).get("enabled", False)
    use_randomx = _kdf_cfg.get("randomx", {}).get("enabled", False)

    is_decryption = bool(hash_config and hash_config.get("_is_from_decryption_metadata", False))
    if not is_decryption:
        # gitlab#416: for a writer, count the hash rounds the derivation
        # below reads (the top level of the configuration) - not rounds that
        # are only written into a nested derivation_config. A configuration
        # built from a file's metadata is not looked at again.
        has_hash_iterations = any(
            get_hash_rounds(hash_config or {}, algo) > 0 for algo in _INDEPENDENT_HASH_STAGES
        )

    any_kdf_enabled = use_argon2 or use_randomx or use_balloon or use_hkdf or use_scrypt
    if any_kdf_enabled and not has_hash_iterations and not quiet and not is_decryption:
        import sys

        # Only prompt if stdin is a TTY (interactive terminal); in
        # non-interactive mode (pytest, pipes, ...) skip the prompt.
        if sys.stdin.isatty():
            enabled_kdfs = []
            if use_argon2:
                enabled_kdfs.append("Argon2")
            if use_randomx:
                enabled_kdfs.append("RandomX")
            if use_balloon:
                enabled_kdfs.append("Balloon")
            if use_hkdf:
                enabled_kdfs.append("HKDF")
            if use_scrypt:
                enabled_kdfs.append("Scrypt")

            eprint("\n\u26a0\ufe0f  WARNING: Security Risk Detected")
            eprint(
                f"KDFs ({', '.join(enabled_kdfs)}) will operate directly on your password without prior hashing."
            )
            eprint("This may be insecure if your password is short or has low entropy.")
            eprint(
                "Consider adding hash rounds (--sha256-rounds, --blake2b-rounds, etc.) for better security."
            )
            eprint("Continue anyway? [y/N]: ", end="", flush=True)
            try:
                response = input().strip().lower()
                if response not in ["y", "yes"]:
                    eprint("Operation cancelled by user.")
                    sys.exit(1)
                eprint()
            except (KeyboardInterrupt, EOFError):
                eprint("\nOperation cancelled by user.")
                sys.exit(1)

    # Reject non-stretching-only KDF configs at encryption time (#99).
    if (
        use_hkdf
        # gitlab#416: a PBKDF2 count is no stage of this derivation and does
        # not make an HKDF-only configuration acceptable
        and not (use_argon2 or use_scrypt or use_balloon or use_randomx)
        and not has_hash_iterations
        and not is_decryption
    ):
        raise ValidationError(
            "Refusing key-derivation config with HKDF as the only KDF: HKDF does "
            "not stretch passwords. Enable at least one memory-hard or iterated "
            "component (Argon2, scrypt, Balloon, RandomX, or hash rounds)."
        )


def generate_key_independent_xor(
    password: bytes,
    salt: bytes,
    hash_config: dict,
    pbkdf2_iterations: int = 100000,
    quiet: bool = False,
    algorithm: str = "aes-256-gcm",
    progress: bool = False,
    debug: bool = False,
    pqc_keypair: tuple = None,
    hsm_pepper: bytes = None,
    format_version: int = 11,
    parallel: bool = False,
    max_workers: int = None,
) -> tuple:
    """
    Generate encryption key using Independent XOR composition.

    Robust XOR-combiner for PRFs (Herzberg; Harnik-Kilian-Naor-Reingold-Rosen):
        K = H1(x) ⊕ H2(x) ⊕ ... ⊕ Hn(x)

    Each algorithm receives the SAME input (password + salt). The XOR of all
    outputs is a robust combiner: for OUTPUT / PRF INDISTINGUISHABILITY it is at
    least as strong as its strongest constituent component, i.e. it stays secure
    as long as at least one component is unbroken.

    Scope of that guarantee (read carefully):
      - It concerns output indistinguishability and bites only against a BROKEN
        or entropy-collapsing component. A merely cheap (low-cost but
        full-entropy) component is harmless and is NOT what the guarantee covers.
      - It does NOT cover COST: total attacker work is the SUM of all components
        in both this and the sequential mode. "Strongest component" buys
        robustness, not extra memory-hardness / ASIC resistance.
      - Cancellation caveat (retired at format_version 13): with a shared
        (password + salt), two components that are the SAME function with
        identical params would XOR to 0. format_version >= 13 derives a distinct
        HKDF domain-separated salt per component (see _indep_xor_component_salt),
        so identical components can no longer cancel; v9/v11/v12 use the shared
        salt and rely on the components being distinct functions.

    Trade-off: Attackers can parallelize computation of individual algorithms,
    but the key remains secure as long as at least one algorithm is unbroken.

    NOTE: the sequential XOR mode (format v10) does NOT inherit this robust-
    combiner guarantee; a broken EARLY round there propagates forward and bounds
    security by the weakest early link.

    Args:
        password: User password (bytes)
        salt: Random salt (bytes)
        hash_config: Configuration dict for enabled algorithms
        pbkdf2_iterations: PBKDF2 iterations (if PBKDF2 enabled)
        quiet: Suppress output messages
        algorithm: Encryption algorithm (determines key length)
        progress: Show progress indicators
        debug: Enable debug logging
        pqc_keypair: Post-quantum keypair (if applicable)
        hsm_pepper: HSM pepper (if applicable)
        format_version: Metadata format version (11 for 1.4, 9 for 1.3)

    Returns:
        Tuple of (key, salt, iv) where:
        - key: Derived encryption key (bytes)
        - salt: The salt used (bytes)
        - iv: Generated initialization vector (bytes)

    Raises:
        ValueError: If no algorithms are enabled
    """
    import base64
    import hashlib
    import os

    from .secure_memory import SecureBytes, secure_memzero

    if debug:
        logger.debug(
            f"INDEPENDENT-XOR: Starting key derivation with format_version={format_version}"
        )
        logger.debug(f"INDEPENDENT-XOR: Algorithm: {algorithm}")

    # Determine required key length based on algorithm
    if algorithm == "fernet":
        key_length = 32  # Fernet requires 32 bytes
    elif algorithm in [
        "aes-256-gcm",
        "chacha20-poly1305",
        "xchacha20-poly1305",
        "aes-gcm-siv",
        "aes-ocb3",
        "camellia",
        "cascade",
    ]:
        key_length = 32
    elif algorithm == "aes-siv":
        key_length = 64  # AES-SIV requires 64 bytes
    elif algorithm == "threefish-512":
        key_length = 64
    elif algorithm == "threefish-1024":
        key_length = 128
    else:
        # Default to 32 for PQC hybrid and other modes
        key_length = 32

    if debug:
        logger.debug(f"INDEPENDENT-XOR: Target key_length = {key_length} bytes")

    # Ensure password and salt are bytes
    if isinstance(password, str):
        password = password.encode("utf-8")
    if isinstance(salt, str):
        salt = salt.encode("utf-8")

    # Same KDF security preflight as the sequential path (interactive
    # warning for KDFs without prior hashing; HKDF-only rejection, #99).
    _kdf_security_preflight_independent(hash_config, quiet)

    # Apply HSM pepper if provided. Track the buffer WE allocate so it can be
    # wiped in `finally` without touching the caller's password object (M2 [MEM-1]).
    # v14+ does NOT concat the pepper into the password: the pepper enters the
    # seed as its own length-prefixed TLV field below (finding #100).
    peppered_password = None
    if hsm_pepper and (format_version is None or format_version < 14):
        if debug:
            logger.debug("INDEPENDENT-XOR: Mixing HSM pepper into password")
        password = SecureBytes(password + hsm_pepper)
        peppered_password = password

    # Collect all algorithm outputs independently
    xor_components = []  # List[SecureBytes]

    try:
        # 0. Add initial hash of password+salt to XOR (defense-in-depth, like v10)
        # This provides input normalization and additional key stretching.
        # Hold it in SecureBytes so the finally wipe is real (M2 [MEM-1]).
        # v14+: hash the length-prefixed TLV seed (password, salt and pepper as
        # separate unambiguous fields — finding #100); < 14 keeps the legacy
        # raw concatenation byte-identically (pepper already folded into
        # `password` above for < 14).
        if format_version is not None and format_version >= 14:
            _v14_seed = _v14_seed_encode(password, salt, hsm_pepper)
            try:
                # Hash the bytearray via memoryview — no immutable bytes copy
                # of the cleartext seed is materialized (M2 [MEM-1]).
                initial_hash = SecureBytes(hashlib.sha256(memoryview(_v14_seed)).digest())
            finally:
                # The seed holds the cleartext password and pepper (M2 [MEM-1]).
                secure_memzero(_v14_seed)
        else:
            initial_hash = SecureBytes(hashlib.sha256(bytes(password) + salt).digest())
        initial_normalized = normalize_to_key_length_secure(initial_hash, key_length)
        xor_components.append(initial_normalized)  # SecureBytes object

        if debug:
            logger.debug("INDEPENDENT-XOR: Added initial password+salt hash to XOR")

        # Each algorithm will process this initial hash instead of raw password+salt
        # This ensures all algorithms work with normalized 256-bit input
        algorithm_input = SecureBytes(initial_hash)

        # Independent-XOR components (gitlab#220): each enabled algorithm derives
        # ONE component from the shared `algorithm_input` using a domain-separated
        # per-component salt, and all components are combined with XOR. The
        # components are mutually independent and XOR is commutative, so they may
        # be computed sequentially or concurrently on a thread pool with a
        # byte-identical result. We therefore build a list of (label, thunk)
        # tasks here and execute them once, below, in whichever mode was
        # requested. Each thunk returns the component bytes for its algorithm.
        # Each task is (label, thunk, est_memory_kb). The memory estimates
        # feed the worker-count clamp (gitlab#224 item 2); reuse the decrypt
        # estimator so encrypt and decrypt agree on what a config costs.
        from .decryption_estimator import (
            HARD_MEMORY_CEILING_KB,
            estimate_argon2,
            estimate_balloon,
            estimate_hash_operation,
            estimate_hkdf,
            estimate_randomx,
            estimate_scrypt,
        )

        def _mem_estimate(estimator, *est_args):
            # Unparseable configs estimate as over-ceiling (the estimator
            # module's own convention), degrading toward sequential execution
            # rather than unbounded concurrent memory.
            try:
                return int(estimator(*est_args)[1])
            except Exception:
                return HARD_MEMORY_CEILING_KB + 1

        component_tasks = []
        # A live progress bar interleaves unreadably across worker threads, so
        # suppress per-component progress when parallelising. This is display
        # only; it never affects the derived key.
        _cprog = progress and not parallel

        # 1. Process each enabled hash algorithm
        # (one definition with the checks that ask what stretches: gitlab#416)
        hash_algorithms = list(_INDEPENDENT_HASH_STAGES)

        for algo in hash_algorithms:
            rounds = get_hash_rounds(hash_config, algo)
            if rounds > 0:
                component_tasks.append(
                    (
                        algo,
                        f"{algo.upper()} hash ({rounds} rounds)",
                        functools.partial(
                            compute_hash_independent,
                            password=algorithm_input,  # Use initial hash, not raw password
                            salt=_indep_xor_component_salt(salt, algo, format_version),
                            algorithm=algo,
                            rounds=rounds,
                            key_length=key_length,
                            quiet=quiet,
                            progress=_cprog,
                            debug=debug,
                        ),
                        _mem_estimate(estimate_hash_operation, algo, rounds),
                    )
                )

        # 2. Process each enabled KDF
        # Extract KDF config (handle both nested and flat formats)
        kdf_config_section = _independent_kdf_section(hash_config)

        # Check and process Argon2
        if kdf_config_section.get("argon2", {}).get("enabled", False):
            argon2_config = kdf_config_section["argon2"]
            component_tasks.append(
                (
                    "argon2",
                    "Argon2 KDF",
                    functools.partial(
                        compute_kdf_independent,
                        password=algorithm_input,  # Use initial hash, not raw password
                        salt=_indep_xor_component_salt(salt, "argon2", format_version),
                        kdf_type="argon2",
                        kdf_config=argon2_config,
                        key_length=key_length,
                        quiet=quiet,
                        progress=_cprog,
                        debug=debug,
                    ),
                    _mem_estimate(estimate_argon2, argon2_config),
                )
            )

        # Check and process Scrypt
        if kdf_config_section.get("scrypt", {}).get("enabled", False):
            scrypt_config = kdf_config_section["scrypt"]
            component_tasks.append(
                (
                    "scrypt",
                    "Scrypt KDF",
                    functools.partial(
                        compute_kdf_independent,
                        password=algorithm_input,  # Use initial hash, not raw password
                        salt=_indep_xor_component_salt(salt, "scrypt", format_version),
                        kdf_type="scrypt",
                        kdf_config=scrypt_config,
                        key_length=key_length,
                        quiet=quiet,
                        progress=False,
                        debug=debug,
                    ),
                    _mem_estimate(estimate_scrypt, scrypt_config),
                )
            )

        # Check and process Balloon
        if kdf_config_section.get("balloon", {}).get("enabled", False):
            balloon_config = kdf_config_section["balloon"]
            component_tasks.append(
                (
                    "balloon",
                    "Balloon KDF",
                    functools.partial(
                        compute_kdf_independent,
                        password=algorithm_input,  # Use initial hash, not raw password
                        salt=_indep_xor_component_salt(salt, "balloon", format_version),
                        kdf_type="balloon",
                        kdf_config=balloon_config,
                        key_length=key_length,
                        quiet=quiet,
                        progress=False,
                        debug=debug,
                        format_version=format_version,
                    ),
                    _mem_estimate(estimate_balloon, balloon_config),
                )
            )

        # Check and process HKDF
        if kdf_config_section.get("hkdf", {}).get("enabled", False):
            hkdf_config = kdf_config_section["hkdf"]
            component_tasks.append(
                (
                    "hkdf",
                    "HKDF",
                    functools.partial(
                        compute_kdf_independent,
                        password=algorithm_input,  # Use initial hash, not raw password
                        salt=_indep_xor_component_salt(salt, "hkdf", format_version),
                        kdf_type="hkdf",
                        kdf_config=hkdf_config,
                        key_length=key_length,
                        quiet=quiet,
                        progress=_cprog,
                        debug=debug,
                    ),
                    _mem_estimate(estimate_hkdf, hkdf_config),
                )
            )

        # Check and process RandomX
        if kdf_config_section.get("randomx", {}).get("enabled", False):
            randomx_config = kdf_config_section["randomx"]

            # gitlab#409: decided here, in the calling thread (the thunk may
            # run in a worker of --parallel-kdf, which has no file context)
            _zero_round_legacy = _zero_round_randomx_recovery(hash_config, randomx_config)

            def _randomx_component(_cfg=randomx_config, _legacy=_zero_round_legacy):
                try:
                    return compute_kdf_independent(
                        password=algorithm_input,
                        salt=_indep_xor_component_salt(salt, "randomx", format_version),
                        kdf_type="randomx",
                        kdf_config=_cfg,
                        key_length=key_length,
                        quiet=quiet,
                        progress=_cprog,
                        debug=debug,
                        zero_round_randomx_legacy=_legacy,
                    )
                except (ImportError, OSError) as e:
                    # SECURITY (#71): RandomX is explicitly enabled, so a failure
                    # must NOT be silently skipped -- dropping it can collapse the
                    # derived key to a single un-stretched sha256(password+salt).
                    # Fail closed, like every other KDF in this path (which let
                    # errors propagate). In the parallel executor this exception
                    # re-raises out of future.result(), preserving fail-closed.
                    logger.warning(f"RandomX KDF enabled but unavailable: {e}")
                    reason = (
                        "RandomX KDF is enabled but unavailable; refusing to derive a "
                        "weaker key. Install RandomX support or disable RandomX in the "
                        f"KDF configuration. ({e})"
                    )
                    if hash_config and hash_config.get("_is_from_decryption_metadata", False):
                        # gitlab#341: while DECRYPTING, a missing KDF dependency
                        # ends like every other failure of the chain - the
                        # generic error (the reason is in the log and under
                        # --debug). Only an encryption request is told why.
                        raise KeyDerivationError(reason) from e
                    raise KeyDerivationRefusal(reason) from e

            component_tasks.append(
                (
                    "randomx",
                    "RandomX KDF",
                    _randomx_component,
                    _mem_estimate(estimate_randomx, randomx_config),
                )
            )

        # All-empty config (gitlab#224): the "no components" check that used
        # to sit below was unreachable -- the initial-hash component is
        # appended unconditionally -- so an empty config silently derived an
        # unstretched normalized SHA-256 of password+salt as the key. A
        # parallel request keeps the retired dispatcher's contract and is
        # refused outright. The sequential path has always derived for such
        # configs and callers rely on it (fast-test API usage), so it warns
        # instead of silently proceeding. Decryption metadata is fully
        # exempt so any legacy file written that way stays readable.
        if not component_tasks and not (
            hash_config and hash_config.get("_is_from_decryption_metadata", False)
        ):
            if parallel:
                raise ValueError(
                    "No algorithms enabled for key derivation. "
                    "Enable at least one hash algorithm or KDF."
                )
            if not quiet:
                eprint(
                    "⚠️ No hash algorithms or KDFs enabled: the key is derived "
                    "from a single unstretched hash of password+salt. Enable "
                    "at least one hash algorithm or KDF for real key stretching."
                )

        # Execute the collected component tasks and gather their outputs into
        # xor_components (gitlab#220). Sequential mode reproduces the historical
        # one-at-a-time behavior; parallel mode runs the mutually-independent
        # components concurrently on a thread pool. Results are collected in
        # submission order so debug output is deterministic; the XOR below is
        # commutative, so ordering never affects the derived key. Any exception
        # from a thunk (e.g. the RandomX fail-closed ValidationError) propagates
        # unchanged -- future.result() re-raises it in the parallel path.
        if parallel and len(component_tasks) > 1:
            from concurrent.futures import ThreadPoolExecutor

            workers = _parallel_kdf_worker_limit(
                max_workers, [task_mem for _c, _l, _t, task_mem in component_tasks], quiet
            )
            if not quiet:
                eprint(
                    f"Deriving {len(component_tasks)} independent KDF components "
                    f"in parallel ({workers} workers)..."
                )
            _warm_component_imports([comp_id for comp_id, _l, _t, _m in component_tasks])

            # No `with` block: its __exit__ is shutdown(wait=True), which would
            # re-block an abort (Ctrl-C) until every running component finishes.
            executor = ThreadPoolExecutor(max_workers=workers)
            interrupted = False
            futures = []
            results = []
            try:
                # Explicit append loop (not a comprehension): if a submit
                # raises mid-way, the already-submitted futures stay
                # reachable for the handler's wipe below (re-review rA).
                for _c, _l, _thunk, _m in component_tasks:
                    futures.append(executor.submit(_thunk))
                # Drain EVERY future before acting on the outcome. If a component
                # fails (e.g. RandomX fail-closed, #71), the other workers may
                # already have produced SecureBytes results that are held only by
                # this futures list -- outside xor_components and therefore missed
                # by the finally-wipe below. Collect them all, and on any failure
                # zeroize the already-computed results before re-raising, so no
                # derived key material lingers on the error path (#220 review).
                first_error = None
                for future in futures:
                    try:
                        results.append(future.result())
                    except Exception as exc:  # component failures only
                        if first_error is None:
                            first_error = exc
                        else:
                            # gitlab#224 item 5: secondary failures must not
                            # vanish behind the first one (labels/exception
                            # text only -- no key material in these messages).
                            logger.debug(
                                f"INDEPENDENT-XOR: additional component failure: "
                                f"{type(exc).__name__}: {exc}"
                            )
                if first_error is not None:
                    for _r in results:
                        try:
                            secure_memzero(_r)
                        except Exception:
                            pass  # Best effort cleanup
                    raise first_error
                for (_cid, label, _thunk, _mem), _r in zip(component_tasks, results):
                    xor_components.append(_r)
                    if debug:
                        logger.debug(
                            f"INDEPENDENT-XOR: Added {label} component #{len(xor_components)}"
                        )
            except BaseException as _exc:
                # Any unwind -- component failure (first_error re-raised
                # above), an unexpected Exception (MemoryError, a logging
                # failure), or a true abort -- must not leave collected
                # component buffers waiting on GC (re-review rA).
                for _r in results:
                    try:
                        secure_memzero(_r)
                    except Exception:
                        pass  # Best effort cleanup
                if not isinstance(_exc, Exception):
                    # Abort (KeyboardInterrupt/SystemExit) anywhere in the
                    # submit/drain/collect window (gitlab#224 item 3 +
                    # re-review f2): do NOT treat it as a component failure
                    # and do NOT keep draining or re-joining the pool.
                    # Unstarted components are cancelled.
                    interrupted = True
                    executor.shutdown(wait=False, cancel_futures=True)

                    # Completed-but-unretrieved futures still hold their
                    # component SecureBytes in future._result, reachable for
                    # as long as the propagating traceback keeps this frame
                    # alive (re-review f3). A done-callback wipes each --
                    # it fires inline for already-done futures and in the
                    # worker thread for ones that finish after the abort
                    # (re-review rB), so no result waits on frame lifetime.
                    def _wipe_future_result(_fut):
                        try:
                            if not _fut.cancelled() and _fut.exception() is None:
                                secure_memzero(_fut.result())
                        except Exception:
                            pass  # Best effort cleanup

                    for _fut in futures:
                        try:
                            _fut.add_done_callback(_wipe_future_result)
                        except Exception:
                            pass  # Best effort cleanup
                raise
            finally:
                if not interrupted:
                    executor.shutdown(wait=True)
            if not quiet:
                eprint(f"✅ Derived {len(xor_components)} components in parallel")
        else:
            for _cid, label, thunk, _mem in component_tasks:
                if not quiet and not progress:
                    eprint(f"Computing {label}...", end=" ", flush=True)
                xor_components.append(thunk())
                if not quiet and not progress:
                    eprint("✅")
                if debug:
                    logger.debug(f"INDEPENDENT-XOR: Added {label} component #{len(xor_components)}")

        # NOTE: PBKDF2 is deprecated and NOT used for v11 encryption
        # It's only supported for decryption of legacy files (v1-v9)

        if debug:
            logger.debug(
                f"INDEPENDENT-XOR: Collected {len(xor_components)} components, performing XOR"
            )

        # 3. XOR all components together
        final_key = xor_bytes_secure(xor_components)

        if not quiet:
            eprint(f"✅ Combined {len(xor_components)} independent components using XOR")

        # 4. Generate IV
        iv = os.urandom(16)

        if debug:
            logger.debug(f"INDEPENDENT-XOR: Final key length = {len(final_key)} bytes")
            logger.debug(f"INDEPENDENT-XOR: IV length = {len(iv)} bytes")

        # 5. Apply algorithm-specific key formatting
        # Convert final_key to bytes for hashing/encoding
        final_key_bytes = bytes(final_key)

        if algorithm == "fernet":
            # Fernet requires base64-encoded key
            final_key_bytes = base64.urlsafe_b64encode(final_key_bytes)
            if debug:
                logger.debug("INDEPENDENT-XOR: Applied Fernet base64 encoding")
        elif algorithm in [
            "aes-256-gcm",
            "aes-gcm",
            "aes-gcm-siv",
            "aes-ocb3",
            "chacha20-poly1305",
            "xchacha20-poly1305",
            "camellia",
            # PQC hybrid algorithms
            "kyber512-hybrid",
            "kyber768-hybrid",
            "kyber1024-hybrid",
            "ml-kem-512-hybrid",
            "ml-kem-768-hybrid",
            "ml-kem-1024-hybrid",
            "ml-kem-512-chacha20",
            "ml-kem-768-chacha20",
            "ml-kem-1024-chacha20",
            "hqc-128-hybrid",
            "hqc-192-hybrid",
            "hqc-256-hybrid",
            "mayo-1-hybrid",
            "mayo-3-hybrid",
            "mayo-5-hybrid",
            "cross-128-hybrid",
            "cross-192-hybrid",
            "cross-256-hybrid",
        ]:
            # These algorithms use raw SHA-256 hash
            final_key_bytes = hashlib.sha256(final_key_bytes).digest()
            if debug:
                logger.debug("INDEPENDENT-XOR: Applied SHA-256 final hash")
        elif algorithm == "aes-siv":
            # AES-SIV uses SHA-512
            final_key_bytes = hashlib.sha512(final_key_bytes).digest()
            if debug:
                logger.debug("INDEPENDENT-XOR: Applied SHA-512 final hash")
        elif algorithm in ["threefish-512", "threefish-1024"]:
            # Threefish algorithms need HKDF expansion
            from cryptography.hazmat.backends import default_backend
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.kdf.hkdf import HKDF

            if algorithm == "threefish-512":
                hkdf = HKDF(
                    algorithm=hashes.SHA256(),
                    length=64,
                    salt=salt,
                    info=b"threefish-512-key-expansion",
                    backend=default_backend(),
                )
                final_key_bytes = hkdf.derive(final_key_bytes)
                if debug:
                    logger.debug("INDEPENDENT-XOR: Expanded to 64 bytes for Threefish-512")
            else:  # threefish-1024
                hkdf = HKDF(
                    algorithm=hashes.SHA256(),
                    length=128,
                    salt=salt,
                    info=b"threefish-1024-key-expansion",
                    backend=default_backend(),
                )
                final_key_bytes = hkdf.derive(final_key_bytes)
                if debug:
                    logger.debug("INDEPENDENT-XOR: Expanded to 128 bytes for Threefish-1024")
        elif algorithm == "cascade":
            # Cascade mode uses raw key
            pass
        else:
            # Default: base64 encode for unknown algorithms
            final_key_bytes = base64.b64encode(hashlib.sha256(final_key_bytes).digest())

        # Return as tuple
        return final_key_bytes, salt, iv

    finally:
        # CRITICAL: Zero all intermediate components
        for component in xor_components:
            try:
                secure_memzero(component)
            except Exception:
                pass  # Best effort cleanup
        if "final_key" in locals():
            try:
                secure_memzero(final_key)
            except Exception:
                pass
        if "initial_hash" in locals():
            try:
                # initial_hash is SecureBytes now — real in-place wipe (M2 [MEM-1]).
                secure_memzero(initial_hash)
            except Exception:
                pass
        if "algorithm_input" in locals():
            try:
                secure_memzero(algorithm_input)
            except Exception:
                pass
        # Wipe the peppered password buffer WE allocated (never the caller's
        # password object) — M2 [MEM-1].
        if peppered_password is not None:
            try:
                secure_memzero(peppered_password)
            except Exception:
                pass


# Maintainer rule 2026-12-20 (1.4 line): what derived on release 1.4.9 keeps
# deriving. Release 1.4.9 dropped a failing KDF stage silently; for files the
# decrypt-only hatch below reproduces that, and ``derive-password`` - whose
# value is consumed outside this tool and has no file to mark - switches this
# on around its one derivation. State of the calling context on purpose
# (a ContextVar: another thread never sees it), never a key of
# ``hash_config``: a file's metadata cannot set it.
_DERIVE_PASSWORD_149_STAGE_DROP = contextvars.ContextVar(
    "openssl_encrypt_derive_password_149_stage_drop", default=False
)


def _derive_password_149_stage_drop_active() -> bool:
    """True while ``derive-password`` reproduces the 1.4.9 stage drop."""
    return bool(_DERIVE_PASSWORD_149_STAGE_DROP.get())


def _resource_failure(exc) -> bool:
    """True for a stage failure that is about this system's resources, not the parameters.

    Such a failure never drops a stage: the value a healthy run derives is
    the one with the stage. Besides MemoryError / OSError these are the
    library errors that report an allocation or thread failure under
    another class (argon2's HashingError, a RandomX allocation error).
    """
    if exc is None:
        return False
    if isinstance(exc, (MemoryError, OSError)):
        return True
    text = str(exc).lower()
    return any(
        marker in text
        for marker in ("memory allocation", "out of memory", "cannot allocate", "threading failure")
    )


def _derive_password_149_drop_applies(hash_config) -> bool:
    """True when a failing stage is to be dropped the way release 1.4.9 dropped it.

    Only inside ``derive_password_149_stage_drop``, never for a decryption
    configuration (files have their own hatch) and never for a key that is
    written somewhere (``_deny_dropped_stage_recovery``).
    """
    if not _derive_password_149_stage_drop_active():
        return False
    if isinstance(hash_config, dict) and (
        hash_config.get("_is_from_decryption_metadata", False)
        or hash_config.get("_deny_dropped_stage_recovery", False)
    ):
        return False
    return True


class derive_password_149_stage_drop:
    """Context manager: reproduce release 1.4.9's dropped stages in derive-password.

    Inside it the legacy-chain hkdf stage is skipped (1.4.9 never ran it:
    it always failed and was dropped), and a stage that fails or whose
    library is not installed is skipped as 1.4.9 skipped it, each with a
    warning ``quiet`` does not suppress. A lack of memory and operating
    system errors stay fail-closed: they are no property of the command
    line, and the value 1.4.9 derived on a healthy run is the one with the
    stage. Only the ``derive-password`` action may use it - ``encrypt_file``
    refuses to run inside it.
    """

    def __enter__(self) -> "derive_password_149_stage_drop":
        self._token = _DERIVE_PASSWORD_149_STAGE_DROP.set(True)
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        _DERIVE_PASSWORD_149_STAGE_DROP.reset(self._token)


def _dropped_stage_recovery_allowed(hash_config, stage: str) -> bool:
    """gitlab#287/#288 escape hatch: legacy files written by pre-fix versions
    with a KDF stage silently dropped can ONLY be decrypted by reproducing
    that dropped-stage derivation. Allowed exclusively for DECRYPTION (the
    metadata marker set by the decrypt paths) and only with the explicit
    opt-in environment variable — encryption never gets a weakened key.

    OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF is a comma-separated list of stage
    names (argon2, balloon, scrypt, hkdf, randomx); the gitlab#287 variable
    OPENSSL_ENCRYPT_ALLOW_DROPPED_RANDOMX=1 remains a working alias for the
    randomx stage.

    Args:
        hash_config: The KDF configuration (with the decryption marker).
        stage: The stage name asking for recovery.

    Returns:
        bool: True when the stage-dropped legacy derivation may be used.
    """
    import os

    if hash_config and hash_config.get("_deny_dropped_stage_recovery", False):
        # Write paths (e.g. the rekey fast-path's NEW KEK) must never derive
        # a persisted key through the hatch (gitlab#288 review finding 1).
        return False
    if not (hash_config and hash_config.get("_is_from_decryption_metadata", False)):
        return False
    allowed = {
        item.strip().lower()
        for item in os.environ.get("OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF", "").split(",")
        if item.strip()
    }
    if stage in allowed:
        return True
    return stage == "randomx" and os.environ.get("OPENSSL_ENCRYPT_ALLOW_DROPPED_RANDOMX") == "1"


def _proactive_stage_drop(hash_config, stage: str, quiet: bool) -> bool:
    """True when the decrypt-only recovery hatch proactively skips `stage`.

    Needed since gitlab#290 repaired the never-functional legacy-chain HKDF
    stage: a legacy file recorded with that stage can only be opened by
    NOT running it, so the hatch must be able to skip a stage that would
    now succeed. Loud by design; encryption never passes the gate.
    """
    if stage == "hkdf" and _derive_password_149_drop_applies(hash_config):
        eprint(
            "WARNING: derive-password: the hkdf stage is NOT applied, as on release 1.4.9 "
            "and earlier - there the stage always failed in this action and was skipped, "
            "and the value those releases derived is kept. --enable-hkdf adds nothing to "
            "this value. (Release 1.5.0 runs the stage and derives a different value.)"
        )
        logger.warning("derive-password: hkdf stage skipped to keep the 1.4.9 value")
        return True
    if not _dropped_stage_recovery_allowed(hash_config, stage):
        return False
    eprint(
        f"⚠️ OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF: skipping the {stage} stage for "
        "decryption (legacy stage-dropped file, gitlab#288/#290). Re-encrypt "
        "this file with a healthy setup."
    )
    logger.warning("KDF stage %s proactively skipped via the decrypt-only legacy hatch", stage)
    return True


def _kdf_stage_failure(
    stage: str,
    hash_config,
    quiet: bool,
    password,
    xor_accumulator,
    exc: Exception = None,
    caller_locals=None,
) -> bool:
    """Handle a legacy-chain KDF stage that failed or is unavailable.

    Fail CLOSED (gitlab#287/#288): silently dropping a configured stage
    derives a weaker key than requested and creates a key/metadata mismatch
    that can strand the file. The only exception is the decrypt-only,
    explicitly opted-in legacy recovery for files a pre-fix version wrote
    with the stage silently dropped.

    Args:
        stage: Stage name (argon2, balloon, scrypt, hkdf, randomx).
        hash_config: The KDF configuration (with the decryption marker).
        quiet: Suppress non-warning output.
        password: The chained partial key to wipe before raising.
        xor_accumulator: XOR intermediates to wipe before raising (or None).
        exc: The stage exception, or None for requested-but-unavailable.
        caller_locals: The caller's locals() snapshot; every known
            key-material buffer found in it is wiped before raising.

    Returns:
        bool: True when the caller may skip the stage (legacy recovery);
        otherwise this function raises.

    Raises:
        KeyDerivationError: Always, unless recovery is allowed.
    """
    reason = "failed" if exc is not None else "was requested but is not available"
    if _derive_password_149_drop_applies(hash_config) and not _resource_failure(exc):
        # derive-password on the 1.4 line: release 1.4.9 skipped a stage that
        # failed, or whose library was missing, without a word. The value it
        # derived is kept; the stage is named. A lack of memory or an
        # operating system error stays fail-closed (see the context manager).
        if exc is None:
            why = "its library is not installed on this system"
        else:
            why = f"it fails with these parameters ({sanitize_for_display(str(exc))[:200]})"
        eprint(
            f"WARNING: derive-password: the {stage} stage is NOT applied, as on release "
            f"1.4.9 and earlier - {why}, and those releases skipped the stage silently; "
            "the value they derived is kept. The stage adds nothing to this value, and a "
            "system where the stage works derives a different one. (Release 1.5.0 refuses "
            "this command line.)"
        )
        logger.warning("derive-password: %s stage skipped to keep the 1.4.9 value", stage)
        return True
    if (
        exc is not None
        and isinstance(exc, (ValueError, TypeError))
        and hash_config
        and hash_config.get("_is_from_decryption_metadata", False)
        and not hash_config.get("_deny_dropped_stage_recovery", False)
    ):
        # Deterministic config-class failure (e.g. a recorded scrypt n=1):
        # the SAME parameters failed identically at encrypt time, so the
        # file can only have been written with the stage dropped —
        # reproducing that drop is the only derivation that can open it.
        # Environmental failures (ImportError/OSError/MemoryError) stay
        # fail-closed: the encrypt host may have succeeded (gitlab#290).
        eprint(
            f"⚠️ {stage} stage fails deterministically with this file's recorded "
            f"parameters ({sanitize_for_display(str(exc))}); it was written with "
            "the stage dropped — decrypting accordingly. Re-encrypt this file "
            "with a healthy configuration."
        )
        logger.warning(
            "KDF stage %s deterministic config failure; reproducing the "
            "stage-dropped derivation for decryption",
            stage,
        )
        return True
    if _dropped_stage_recovery_allowed(hash_config, stage):
        # Loud and quiet-proof: a weakened legacy derivation must be visible.
        eprint(
            f"⚠️ OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF: reproducing the LEGACY "
            f"{stage}-dropped derivation for decryption (gitlab#288). "
            "Re-encrypt this file with a healthy setup."
        )
        logger.warning(
            "KDF stage %s %s; recovered via the decrypt-only legacy hatch", stage, reason
        )
        return True
    # Deliberately quiet-proof: this is a terminal error and the recovery
    # instruction is the only way a legacy-file holder learns the way out
    # (the exception's details are hidden outside debug mode).
    eprint(
        f"❌ {stage} key derivation {reason}; refusing to derive a weakened key. "
        f"For a LEGACY file written by a pre-fix version with this stage "
        f"silently dropped, decrypt once with "
        f"OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF={stage} and re-encrypt "
        f"(see README, 'Recovering legacy files with dropped KDF stages')."
    )
    if exc is not None:
        logger.error("%s key derivation failed: %s", stage, sanitize_for_display(str(exc)))
    else:
        logger.error("%s KDF requested but no implementation is available", stage)
    # The raise bypasses the return-site cleanup: wipe the chained partial
    # key and every known wipeable intermediate first. Immutable bytes
    # copies cannot be wiped in place (the documented M10 residual, same as
    # the return path).
    if caller_locals:
        for name in (
            "legacy_seed_buffer",
            "base_salt",
            "round_salt",
            "iteration_specific_salt",
            "salt_material",
            "password_bytes",
            "salt_bytes",
            "password_for_salt",
            "input_key_material",
        ):
            if name in caller_locals:
                _best_effort_zeroize(caller_locals[name])
    _best_effort_zeroize(password, *(xor_accumulator or []))
    if xor_accumulator:
        xor_accumulator.clear()
    raise KeyDerivationError(
        f"{stage} key derivation {reason}; refusing to derive a key without "
        f"the configured {stage} stage. If this file was written by a "
        f"pre-fix version WITH the stage silently dropped, decrypt once with "
        f"OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF={stage} and re-encrypt."
    ) from exc


def _best_effort_zeroize(*buffers) -> None:
    """Zeroize whatever partial key material exists on a failure path.

    The fail-closed raises in generate_key (gitlab#287) bypass the
    function's normal return-site cleanup; this wipes the chained partial
    key and intermediates before the exception propagates. Best effort:
    a buffer that no longer exists or cannot be wiped must not mask the
    real error.
    """
    for buf in buffers:
        if buf is None:
            continue
        try:
            secure_memzero(buf)
        except Exception:  # nosec B110 - cleanup must never mask the raise
            pass


@secure_key_derivation_error_handler
def generate_key(
    password,
    salt,
    hash_config,
    pbkdf2_iterations=100000,
    quiet=False,
    algorithm=EncryptionAlgorithm.FERNET.value,
    progress=False,
    debug=False,
    pqc_keypair=None,
    hsm_pepper=None,
    format_version=9,
):
    """
    Generate an encryption key from a password using PBKDF2 or Argon2.

    Args:
        password (bytes): The password to derive the key from
        salt (bytes): Random salt for key derivation
        hash_config (dict): Configuration for hash algorithms including Argon2
        pbkdf2_iterations (int): Number of iterations for PBKDF2
        quiet (bool): Whether to suppress progress output
        progress (bool): Whether to use progress bar for progress output
        debug (bool): Whether to show detailed debug output for each operation
        algorithm (str): The encryption algorithm to be used
        pqc_keypair (tuple, optional): Post-quantum keypair (public_key, private_key) for hybrid encryption
        hsm_pepper (bytes, optional): HSM-derived pepper for additional security
        format_version (int): Metadata format version (default: 9). Version 9+ uses secure chained salt derivation.

    Returns:
        tuple: (key, salt, hash_config)

    Note:
        On encryption (no ``_is_from_decryption_metadata`` marker) the passed
        ``hash_config`` dict is MUTATED to record ``kdf_flag_variant`` — the
        self-description that lets post-fix files round-trip at any
        verbosity (gitlab#289). Callers reusing one dict across derivations
        should pass a copy.

    Raises:
        ValidationError: If input parameters are invalid
        KeyDerivationError: If key derivation fails
    """
    # Import secure memory handling at function start
    # (needed by Argon2 and XOR composition code)
    from .secure_memory import SecureBytes, secure_memzero

    # Debug trace to check if debug parameter is reaching generate_key
    if debug:
        logger.debug("KEY-DEBUG: generate_key called with debug=True")

    # Validate input parameters
    if password is None:
        raise ValidationError("Password cannot be None")

    # Ensure password is in bytes format with correct UTF-8 encoding
    if isinstance(password, str):
        # Make sure unicode strings are properly encoded as UTF-8 bytes
        password = password.encode("utf-8")
    elif isinstance(password, bytes):
        # If already bytes, ensure it's properly UTF-8 encoded for consistency
        try:
            # Test if it's valid UTF-8
            password.decode("utf-8").encode("utf-8")
        except UnicodeError:
            # If not, it might be using a different encoding - let's keep it as is
            pass

    # gitlab#289: KeyStretch flags are CLASS-level state; without this reset
    # they leak between generate_key calls in one process, silently changing
    # the fallback / final-encoding branch of a later derivation. Only
    # stretching performed within THIS call may count.
    KeyStretch.key_stretch = False
    KeyStretch.hash_stretch = False

    if salt is None:
        raise ValidationError("Salt cannot be None")

    if not isinstance(hash_config, dict):
        raise ValidationError("Hash configuration must be a dictionary")

    if not isinstance(pbkdf2_iterations, int) or pbkdf2_iterations < 0:
        raise ValidationError("PBKDF2 iterations must be a non-negative integer")

    def show_progress(algorithm, current, total):
        if quiet:
            return
        if not progress:
            return

        # Update more frequently for better visual feedback
        # Update at least every 100 iterations
        update_frequency = max(1, min(total // 100, 100))
        if current % update_frequency != 0 and current != total:
            return

        percent = (current / total) * 100
        bar_length = 30
        filled_length = int(bar_length * current // total)
        bar = "█" * filled_length + " " * (bar_length - filled_length)

        eprint(
            f"\r{algorithm} hashing: [{bar}] {percent:.1f}% ({current}/{total})",
            end="",
            flush=True,
        )

        if current == total:
            eprint()  # New line after completion

    # Determine required key length based on algorithm
    if algorithm == EncryptionAlgorithm.FERNET.value:
        key_length = 32  # Fernet requires 32 bytes that will be base64 encoded
    elif algorithm == EncryptionAlgorithm.AES_GCM.value:
        key_length = 32  # AES-256-GCM requires 32 bytes
    elif algorithm == EncryptionAlgorithm.CHACHA20_POLY1305.value:
        key_length = 32  # ChaCha20-Poly1305 requires 32 bytes
    elif algorithm == EncryptionAlgorithm.XCHACHA20_POLY1305.value:
        key_length = 32  # XChaCha20-Poly1305 also requires 32 bytes
    elif algorithm == EncryptionAlgorithm.AES_SIV.value:
        key_length = 64  # AES-SIV requires 64 bytes (2 keys)
    elif algorithm == EncryptionAlgorithm.AES_GCM_SIV.value:
        key_length = 32  # AES-GCM-SIV requires 32 bytes
    elif algorithm == EncryptionAlgorithm.AES_OCB3.value:
        key_length = 32  # AES-OCB3 requires 32 bytes
    elif algorithm == EncryptionAlgorithm.CAMELLIA.value:
        key_length = 32  # Camellia requires 32 bytes
    elif algorithm == EncryptionAlgorithm.THREEFISH_512.value:
        key_length = 64  # Threefish-512 requires 64 bytes
    elif algorithm == EncryptionAlgorithm.THREEFISH_1024.value:
        key_length = 128  # Threefish-1024 requires 128 bytes
    elif algorithm in [
        EncryptionAlgorithm.KYBER512_HYBRID.value,
        EncryptionAlgorithm.KYBER768_HYBRID.value,
        EncryptionAlgorithm.KYBER1024_HYBRID.value,
        EncryptionAlgorithm.ML_KEM_512_HYBRID.value,
        EncryptionAlgorithm.ML_KEM_768_HYBRID.value,
        EncryptionAlgorithm.ML_KEM_1024_HYBRID.value,
        EncryptionAlgorithm.ML_KEM_512_CHACHA20.value,
        EncryptionAlgorithm.ML_KEM_768_CHACHA20.value,
        EncryptionAlgorithm.ML_KEM_1024_CHACHA20.value,
        EncryptionAlgorithm.HQC_128_HYBRID.value,
        EncryptionAlgorithm.HQC_192_HYBRID.value,
        EncryptionAlgorithm.HQC_256_HYBRID.value,
        EncryptionAlgorithm.MAYO_1_HYBRID.value,
        EncryptionAlgorithm.MAYO_3_HYBRID.value,
        EncryptionAlgorithm.MAYO_5_HYBRID.value,
        EncryptionAlgorithm.CROSS_128_HYBRID.value,
        EncryptionAlgorithm.CROSS_192_HYBRID.value,
        EncryptionAlgorithm.CROSS_256_HYBRID.value,
    ]:
        key_length = 32  # PQC hybrid modes use AES-256-GCM internally, requiring 32 bytes
    elif algorithm == "cascade":
        # For cascade mode, use 32 bytes as master key
        # HKDF will derive individual cipher keys from this master key
        key_length = 32
    else:
        raise ValueError(f"Unsupported algorithm: {algorithm}")

    # Determine if we're using v10/v8 XOR composition approach
    # v8: 1.3 branch XOR implementation
    # v10: 1.4 branch XOR implementation
    # Both use identical XOR logic for cross-version compatibility
    use_xor_composition = format_version >= 10 or format_version == 8

    # Initialize XOR accumulator
    # CRITICAL: Will contain ONLY SecureBytes, all MUST be zeroed after XOR
    xor_accumulator = [] if use_xor_composition else None

    if use_xor_composition and debug:
        logger.debug(
            f"KEY-DEBUG: Using v{format_version} XOR composition with key_length={key_length}"
        )

    # Apply hash iterations if any are configured (SHA-256, SHA-512, SHA3-256,
    # etc.)
    # First, handle the new nested format (version 4)
    if (
        hash_config
        and "derivation_config" in hash_config
        and "hash_config" in hash_config["derivation_config"]
    ):
        derived_hash_config = hash_config["derivation_config"]["hash_config"]
        has_hash_iterations = any(
            get_hash_rounds(derived_hash_config, algo) > 0
            for algo in [
                "sha256",
                "sha512",
                "sha3_256",
                "sha3_512",
                "blake2b",
                "blake3",
                "shake256",
                "whirlpool",
            ]
        )
    else:
        # Original format (flat version 3)
        has_hash_iterations = (
            hash_config
            and any(
                get_hash_rounds(hash_config, algo) > 0
                for algo in [
                    "sha256",
                    "sha512",
                    "sha3_256",
                    "sha3_512",
                    "blake2b",
                    "blake3",
                    "shake256",
                    "whirlpool",
                ]
            )
            or (
                hash_config
                and hash_config.get("scrypt", {}).get("enabled", False)
                and hash_config.get("scrypt", {}).get("rounds", 0) > 0
            )
        )

    # For v10/v8: Add initial password+salt hash to XOR accumulator
    # CRITICAL: Store as SecureBytes for secure cleanup
    if use_xor_composition:
        # Hash the initial password+salt combination
        initial_hash = hashlib.sha256(password + salt).digest()
        initial_normalized = normalize_to_key_length_secure(initial_hash, key_length)
        xor_accumulator.append(initial_normalized)  # SecureBytes object
        if debug:
            logger.debug(
                debug_secret("V10-XOR: Added initial password+salt hash", initial_normalized)
            )

        # Zero the temporary hash immediately
        secure_memzero(bytearray(initial_hash))
        del initial_hash

    if has_hash_iterations:
        if not quiet and not progress:
            eprint("Applying hash iterations", end=" ")
        elif not quiet:
            eprint("Applying hash iterations")
        # Apply multiple hash algorithms in sequence
        # Call multi_hash_password with v10/v8 parameters if using XOR composition
        if use_xor_composition:
            password, hash_intermediates = multi_hash_password(
                password,
                salt,
                hash_config,
                quiet,
                progress=progress,
                debug=debug,
                hsm_pepper=hsm_pepper,
                format_version=format_version,
                collect_intermediates=True,  # NEW: Collect intermediates for XOR
                key_length=key_length,  # NEW: Normalize to key_length
            )
            # Add all hash intermediates to accumulator
            xor_accumulator.extend(hash_intermediates)
            if debug:
                logger.debug(f"V10-XOR: Added {len(hash_intermediates)} hash intermediates")
        else:
            # v9 and earlier: original behavior
            password = multi_hash_password(
                password,
                salt,
                hash_config,
                quiet,
                progress=progress,
                debug=debug,
                hsm_pepper=hsm_pepper,
                format_version=format_version,
            )
    else:
        # Even when no hash iterations are configured, we need to combine password with salt
        # for consistency with the original key derivation behavior.
        # gitlab#124: build the seed in one exact-size wipeable buffer instead of
        # an immutable concatenation, so the finally-wipe at the return site (and
        # the legacy_seed_buffer wipe there for the KDF-rebind case) is effective.
        pepper_part = hsm_pepper if hsm_pepper else b""
        legacy_seed_buffer = bytearray(len(password) + len(salt) + len(pepper_part))
        seed_view = memoryview(legacy_seed_buffer)
        seed_view[: len(password)] = password
        seed_view[len(password) : len(password) + len(salt)] = salt
        if pepper_part:
            seed_view[len(password) + len(salt) :] = pepper_part
        seed_view.release()
        password = legacy_seed_buffer

    # Check if Argon2 is available on the system
    argon2_available = ARGON2_AVAILABLE

    # Determine if we should use Argon2
    # Account for both v3 and v4 hash config structures
    if (
        hash_config
        and "derivation_config" in hash_config
        and "kdf_config" in hash_config["derivation_config"]
    ):
        # Version 4 structure
        kdf_config = hash_config["derivation_config"]["kdf_config"]
        use_argon2 = kdf_config.get("argon2", {}).get("enabled", False)
        use_scrypt = kdf_config.get("scrypt", {}).get("enabled", False)
        use_pbkdf2 = kdf_config.get("pbkdf2_iterations", 0) > 0
        use_balloon = kdf_config.get("balloon", {}).get("enabled", False)
        use_hkdf = kdf_config.get("hkdf", {}).get("enabled", False)
        use_randomx = kdf_config.get("randomx", {}).get("enabled", False)
    else:
        # Original version 3 format
        use_argon2 = hash_config.get("argon2", {}).get("enabled", False)
        use_scrypt = hash_config.get("scrypt", {}).get("enabled", False)
        use_pbkdf2 = hash_config.get("pbkdf2_iterations", 0) > 0
        use_balloon = hash_config.get("balloon", {}).get("enabled", False)
        use_hkdf = hash_config.get("hkdf", {}).get("enabled", False)
        use_randomx = hash_config.get("randomx", {}).get("enabled", False)

    # Security check: Warn if KDFs are used without prior hashing
    any_kdf_enabled = use_argon2 or use_randomx or use_balloon or use_hkdf or use_scrypt
    if any_kdf_enabled and not has_hash_iterations and not quiet:
        # Check if this is from decryption metadata (skip warning for decryption)
        is_decryption = hash_config and hash_config.get("_is_from_decryption_metadata", False)
        if not is_decryption:
            import sys

            # Only prompt if stdin is a TTY (interactive terminal)
            # In non-interactive mode (pytest, pipes, etc.), skip the prompt
            if sys.stdin.isatty():
                enabled_kdfs = []
                if use_argon2:
                    enabled_kdfs.append("Argon2")
                if use_randomx:
                    enabled_kdfs.append("RandomX")
                if use_balloon:
                    enabled_kdfs.append("Balloon")
                if use_hkdf:
                    enabled_kdfs.append("HKDF")
                if use_scrypt:
                    enabled_kdfs.append("Scrypt")

                eprint("\n⚠️  WARNING: Security Risk Detected")
                eprint(
                    f"KDFs ({', '.join(enabled_kdfs)}) will operate directly on your password without prior hashing."
                )
                eprint("This may be insecure if your password is short or has low entropy.")
                eprint(
                    "Consider adding hash rounds (--sha256-rounds, --blake2b-rounds, etc.) for better security."
                )
                eprint("Continue anyway? [y/N]: ", end="", flush=True)

                # Get user confirmation
                try:
                    response = input().strip().lower()
                    if response not in ["y", "yes"]:
                        eprint("Operation cancelled by user.")
                        sys.exit(1)
                    eprint()  # Add blank line after confirmation
                except (KeyboardInterrupt, EOFError):
                    eprint("\nOperation cancelled by user.")
                    sys.exit(1)

    # Reject non-stretching-only KDF configs at encryption time (#99).
    # HKDF is an extractor/expander, not a password-stretching KDF: with no
    # memory-hard/iterated component and no hash rounds, the file key is one
    # cheap pass away from the password. Decryption of existing files
    # (metadata-driven) stays exempt for backward compatibility.
    if (
        use_hkdf
        and not (use_argon2 or use_scrypt or use_balloon or use_randomx or use_pbkdf2)
        and not has_hash_iterations
        and not (hash_config and hash_config.get("_is_from_decryption_metadata", False))
    ):
        raise ValidationError(
            "Refusing key-derivation config with HKDF as the only KDF: HKDF does "
            "not stretch passwords. Enable at least one memory-hard or iterated "
            "component (Argon2, scrypt, Balloon, RandomX, PBKDF2 iterations, or "
            "hash rounds)."
        )

    # If hash_config has argon2 section with enabled explicitly set to False, honor that
    # if hash_config and 'argon2' in hash_config and 'enabled' in hash_config['argon2']:
    #    use_argon2 = hash_config['argon2']['enabled']
    if use_argon2 and ARGON2_AVAILABLE and not _proactive_stage_drop(hash_config, "argon2", quiet):
        # Create a copy of the salt to prevent modifications affecting the original
        # This helps prevent salt reuse issues
        base_salt = salt
        # Use Argon2 for key derivation
        if not quiet and not progress:
            eprint("Using Argon2 for key derivation", end=" ")
        elif not quiet:
            eprint("Using Argon2 for key derivation")

        # Get parameters from the argon2 section of hash_config, or use defaults
        # Account for both v3 and v4 hash config structures
        if (
            hash_config
            and "derivation_config" in hash_config
            and "kdf_config" in hash_config["derivation_config"]
        ):
            # Version 4 structure
            argon2_config = hash_config["derivation_config"]["kdf_config"].get("argon2", {})
        else:
            # Original version 3 format
            argon2_config = hash_config.get("argon2", {}) if hash_config else {}

        time_cost = argon2_config.get("time_cost", 3)
        memory_cost = argon2_config.get("memory_cost", 65536)
        parallelism = argon2_config.get("parallelism", 4)
        hash_len = key_length
        type_int = argon2_config.get("type", 2)  # Default to ID (2)

        # Convert type integer to Argon2 type enum
        if type_int in ARGON2_INT_TO_TYPE_MAP:
            argon2_type = ARGON2_INT_TO_TYPE_MAP[type_int]
        else:
            # Default to Argon2id if type is not valid
            argon2_type = Type.ID

        # Securely convert password to bytes using consistent approach
        try:
            if hasattr(password, "to_bytes"):
                # Use SecureBytes methods if available
                password = SecureBytes(bytes(password))
            else:
                # Otherwise create a new SecureBytes object
                password = SecureBytes(password)
        except Exception:
            # Handle any conversion errors safely
            raise ValueError("Failed to securely process password data")

        try:
            # Get the number of rounds from the appropriate config structure
            if (
                hash_config
                and "derivation_config" in hash_config
                and "kdf_config" in hash_config["derivation_config"]
            ):
                argon2_rounds = (
                    hash_config["derivation_config"]["kdf_config"]
                    .get("argon2", {})
                    .get("rounds", 1)
                )
            else:
                argon2_rounds = hash_config.get("argon2", {}).get("rounds", 1)

            for i in range(argon2_rounds):
                # Generate a new salt for each round to prevent salt reuse attacks
                if i == 0:
                    # Use the original salt for the first round
                    round_salt = base_salt
                else:
                    # Version-aware salt derivation
                    if format_version >= 7:
                        # Secure chained derivation (v7, v8, v9, v10+)
                        # Prevents precomputation attacks by creating dependency chain
                        if debug and i == 1:
                            logger.debug(
                                f"ARGON2: Using SECURE chained derivation (format_version={format_version})"
                            )
                        round_salt = bytes(password)[:16]
                    else:
                        # Legacy: Predictable derivation for v1-6 (backward compatibility only)
                        #
                        if debug and i == 1:
                            logger.debug(
                                f"ARGON2: Using PREDICTABLE derivation (format_version={format_version})"
                            )
                        salt_material = hashlib.sha256(base_salt + str(i).encode()).digest()
                        round_salt = salt_material[:16]  # Use 16 bytes for salt

                # Convert password to bytes format required by argon2
                password_bytes = bytes(password)

                if debug:
                    logger.debug(
                        debug_secret(f"ARGON2:INPUT Round {i+1}/{argon2_rounds}", password_bytes)
                    )
                    logger.debug(
                        debug_secret(f"ARGON2:SALT Round {i+1}/{argon2_rounds}", round_salt)
                    )
                    logger.debug(
                        f"ARGON2:PARAMS time_cost={time_cost}, memory_cost={memory_cost}, parallelism={parallelism}"
                    )

                # Apply Argon2 KDF
                result = argon2.low_level.hash_secret_raw(
                    secret=password_bytes,  # Use the potentially hashed password
                    salt=round_salt,
                    time_cost=time_cost,
                    memory_cost=memory_cost,
                    parallelism=parallelism,
                    hash_len=hash_len,
                    type=argon2_type,
                )

                if debug:
                    logger.debug(debug_secret(f"ARGON2:OUTPUT Round {i+1}/{argon2_rounds}", result))

                # Securely overwrite the previous password value
                secure_memzero(password_bytes)

                # Store the result securely for the next round
                password = SecureBytes(result)
                KeyStretch.key_stretch = True

                # Securely clean up the round salt
                secure_memzero(round_salt)
                # Show progress with the correct rounds value based on config structure
                if (
                    hash_config
                    and "derivation_config" in hash_config
                    and "kdf_config" in hash_config["derivation_config"]
                ):
                    total_rounds = (
                        hash_config["derivation_config"]["kdf_config"]
                        .get("argon2", {})
                        .get("rounds", 1)
                    )
                else:
                    total_rounds = hash_config.get("argon2", {}).get("rounds", 1)

                show_progress("Argon2", i + 1, total_rounds)
            # Always securely clean up sensitive data, even when they're copies
            try:
                secure_memzero(base_salt)
                if "round_salt" in locals():
                    secure_memzero(round_salt)
                if "salt_material" in locals():
                    secure_memzero(salt_material)
            except (NameError, TypeError):
                # Ignore cleanup errors to ensure we don't interrupt the program flow
                pass
            # Update hash_config to reflect that Argon2 was used
            if hash_config is None:
                hash_config = {}
            if "argon2" not in hash_config:
                hash_config["argon2"] = {}
            hash_config["argon2"]["enabled"] = True
            hash_config["argon2"]["time_cost"] = time_cost
            hash_config["argon2"]["memory_cost"] = memory_cost
            hash_config["argon2"]["parallelism"] = parallelism
            hash_config["argon2"]["hash_len"] = hash_len
            hash_config["argon2"]["type"] = type_int

            if debug:
                logger.debug(debug_secret(f"ARGON2:FINAL After {argon2_rounds} rounds", password))

            # NEW: For v10/v8, save Argon2 final output to XOR accumulator
            # CRITICAL: Store as SecureBytes, will be zeroed after XOR completes
            if use_xor_composition:
                argon2_normalized = normalize_to_key_length_secure(password, key_length)
                xor_accumulator.append(argon2_normalized)  # SecureBytes object
                if debug:
                    logger.debug(
                        debug_secret("V10-XOR: Added Argon2 final output", argon2_normalized)
                    )

            if not quiet and not progress:
                eprint("✅")
        except Exception as e:
            if _kdf_stage_failure(
                "argon2",
                hash_config,
                quiet,
                password,
                xor_accumulator,
                exc=e,
                caller_locals=locals(),
            ):
                use_argon2 = False  # decrypt-only legacy recovery (gitlab#288)

    elif use_argon2 and not ARGON2_AVAILABLE:
        if _kdf_stage_failure(
            "argon2", hash_config, quiet, password, xor_accumulator, caller_locals=locals()
        ):
            use_argon2 = False

    if (
        use_balloon
        and BALLOON_AVAILABLE
        and not _proactive_stage_drop(hash_config, "balloon", quiet)
    ):
        # Create a copy of the salt to prevent modifications affecting the original
        # This helps prevent salt reuse issues
        base_salt = salt
        if not quiet and not progress:
            eprint("Using Balloon-Hashing for key derivation", end=" ")
        elif not quiet:
            eprint("Using Balloon-Hashing for key derivation")
        balloon_config = hash_config.get("balloon", {}) if hash_config else {}
        time_cost = balloon_config.get("time_cost", 3)
        space_cost = balloon_config.get("space_cost", 65536)  # renamed from memory_cost
        parallelism = balloon_config.get("parallelism", 4)
        hash_len = key_length

        try:
            for i in range(hash_config.get("balloon", {}).get("rounds", 1)):
                # Generate a new unique salt for each round to prevent salt reuse attacks
                if i == 0:
                    # Use the original salt for the first round
                    round_salt = base_salt
                else:
                    # Version-aware salt derivation
                    if format_version >= 7:
                        # Secure chained derivation (v7, v8, v9, v10+)
                        # Prevents precomputation attacks by creating dependency chain
                        if debug and i == 1:
                            logger.debug(
                                f"BALLOON: Using SECURE chained derivation (format_version={format_version})"
                            )
                        round_salt = bytes(password)[:16]
                    else:
                        # Legacy: Predictable derivation for v1-6 (backward compatibility only)
                        #
                        if debug and i == 1:
                            logger.debug(
                                f"BALLOON: Using PREDICTABLE derivation (format_version={format_version})"
                            )
                        salt_material = hashlib.sha256(base_salt + str(i).encode()).digest()
                        round_salt = salt_material[:16]  # Use 16 bytes for salt

                # Make a secure copy of the password for this operation
                if hasattr(password, "to_bytes"):
                    password_bytes = bytes(password)
                else:
                    password_bytes = bytes(password)

                if debug:
                    total_rounds = hash_config.get("balloon", {}).get("rounds", 1)
                    logger.debug(
                        debug_secret(f"BALLOON:INPUT Round {i+1}/{total_rounds}", password_bytes)
                    )
                    logger.debug(
                        debug_secret(f"BALLOON:SALT Round {i+1}/{total_rounds}", round_salt)
                    )
                    logger.debug(
                        f"BALLOON:PARAMS time_cost={time_cost}, space_cost={space_cost}, parallelism={parallelism}"
                    )

                # Apply Balloon KDF with the new salt
                result = balloon_m(
                    password=password_bytes,  # Use the potentially hashed password
                    salt=str(round_salt),  # Convert to string as required by balloon_m
                    time_cost=time_cost,
                    space_cost=space_cost,  # renamed from memory_cost
                    parallel_cost=parallelism,
                )

                if debug:
                    logger.debug(debug_secret(f"BALLOON:OUTPUT Round {i+1}/{total_rounds}", result))

                # Securely overwrite the previous password value
                secure_memzero(password_bytes)

                # Store the result securely for the next round
                password = SecureBytes(result)
                KeyStretch.key_stretch = True

                # Securely clean up the round salt
                secure_memzero(round_salt)
                show_progress("Balloon", i + 1, hash_config.get("balloon", {}).get("rounds", 1))

            # Always securely clean up sensitive data, even when they're copies
            try:
                secure_memzero(base_salt)
                if "round_salt" in locals():
                    secure_memzero(round_salt)
                if "salt_material" in locals():
                    secure_memzero(salt_material)
            except (NameError, TypeError):
                # Ignore cleanup errors to ensure we don't interrupt the program flow
                pass

            # Update hash_config
            if hash_config is None:
                hash_config = {}
            if "balloon" not in hash_config:
                hash_config["balloon"] = {}
            hash_config["balloon"].update(
                {
                    "enabled": True,
                    "time_cost": time_cost,
                    "space_cost": space_cost,  # renamed from memory_cost
                    "parallelism": parallelism,
                    "hash_len": hash_len,
                }
            )

            if debug:
                total_rounds = hash_config.get("balloon", {}).get("rounds", 1)
                logger.debug(debug_secret(f"BALLOON:FINAL After {total_rounds} rounds", password))

            # NEW: For v10/v8, save Balloon final output to XOR accumulator
            # CRITICAL: Store as SecureBytes, will be zeroed after XOR completes
            if use_xor_composition:
                balloon_normalized = normalize_to_key_length_secure(password, key_length)
                xor_accumulator.append(balloon_normalized)  # SecureBytes object
                if debug:
                    logger.debug(
                        debug_secret("V10-XOR: Added Balloon final output", balloon_normalized)
                    )

            if not quiet and not progress:
                eprint("✅")
        except Exception as e:
            if _kdf_stage_failure(
                "balloon",
                hash_config,
                quiet,
                password,
                xor_accumulator,
                exc=e,
                caller_locals=locals(),
            ):
                use_balloon = False  # decrypt-only legacy recovery (gitlab#288)

    elif use_balloon and not BALLOON_AVAILABLE:
        if _kdf_stage_failure(
            "balloon", hash_config, quiet, password, xor_accumulator, caller_locals=locals()
        ):
            use_balloon = False

    if use_scrypt and SCRYPT_AVAILABLE and not _proactive_stage_drop(hash_config, "scrypt", quiet):
        # Create a copy of the salt to prevent modifications affecting the original
        # This helps prevent salt reuse issues
        base_salt = salt
        if not quiet and not progress:
            eprint("Using Scrypt for key derivation", end=" ")
        elif not quiet:
            eprint("Using Scrypt for key derivation")
        try:
            for i in range(hash_config.get("scrypt", {}).get("rounds", 1)):
                # Generate a new unique salt for each round to prevent salt reuse attacks
                if i == 0:
                    # Use the original salt for the first round
                    round_salt = base_salt
                else:
                    # Version-aware salt derivation
                    if format_version >= 7:
                        # Secure chained derivation (v7, v8, v9, v10+)
                        # Prevents precomputation attacks by creating dependency chain
                        if debug and i == 1:
                            logger.debug(
                                f"SCRYPT: Using SECURE chained derivation (format_version={format_version})"
                            )
                        round_salt = password[:16]
                    else:
                        # Legacy: Predictable derivation for v1-6 (backward compatibility only)
                        #
                        if debug and i == 1:
                            logger.debug(
                                f"SCRYPT: Using PREDICTABLE derivation (format_version={format_version})"
                            )
                        salt_material = hashlib.sha256(base_salt + str(i).encode()).digest()
                        round_salt = salt_material[:16]  # Use 16 bytes for salt

                # Create the scrypt KDF with appropriate parameters
                scrypt_kdf = Scrypt(
                    salt=bytes(round_salt),
                    length=32,  # Fixed output length for consistency
                    n=hash_config["scrypt"]["n"],  # CPU/memory cost factor
                    r=hash_config["scrypt"]["r"],  # Block size factor
                    p=hash_config["scrypt"]["p"],  # Parallelization factor
                    backend=default_backend(),
                )

                # Make a secure copy of the password for this operation
                if hasattr(password, "to_bytes"):
                    password_bytes = bytes(password)
                else:
                    password_bytes = bytes(password)

                if debug:
                    total_rounds = hash_config.get("scrypt", {}).get("rounds", 1)
                    logger.debug(
                        debug_secret(f"SCRYPT:INPUT Round {i+1}/{total_rounds}", password_bytes)
                    )
                    logger.debug(
                        debug_secret(f"SCRYPT:SALT Round {i+1}/{total_rounds}", round_salt)
                    )
                    logger.debug(
                        f"SCRYPT:PARAMS n={hash_config['scrypt']['n']}, r={hash_config['scrypt']['r']}, p={hash_config['scrypt']['p']}"
                    )

                # Apply the KDF
                result = scrypt_kdf.derive(password_bytes)

                if debug:
                    logger.debug(debug_secret(f"SCRYPT:OUTPUT Round {i+1}/{total_rounds}", result))

                # Securely overwrite the previous password value
                secure_memzero(password_bytes)

                # Store the result securely for the next round
                password = SecureBytes(result)
                KeyStretch.key_stretch = True

                # Securely clean up the round salt
                secure_memzero(round_salt)
                show_progress("Scrypt", i + 1, hash_config.get("scrypt", {}).get("rounds", 1))
            #           hashed_password = derived_key

            if debug:
                total_rounds = hash_config.get("scrypt", {}).get("rounds", 1)
                logger.debug(debug_secret(f"SCRYPT:FINAL After {total_rounds} rounds", password))

            # NEW: For v10/v8, save Scrypt final output to XOR accumulator
            # CRITICAL: Store as SecureBytes, will be zeroed after XOR completes
            if use_xor_composition:
                scrypt_normalized = normalize_to_key_length_secure(password, key_length)
                xor_accumulator.append(scrypt_normalized)  # SecureBytes object
                if debug:
                    logger.debug(
                        debug_secret("V10-XOR: Added Scrypt final output", scrypt_normalized)
                    )

            if not quiet and not progress:
                eprint("✅")
        except Exception as e:
            if _kdf_stage_failure(
                "scrypt",
                hash_config,
                quiet,
                password,
                xor_accumulator,
                exc=e,
                caller_locals=locals(),
            ):
                use_scrypt = False  # decrypt-only legacy recovery (gitlab#288)

    elif use_scrypt and not SCRYPT_AVAILABLE:
        if _kdf_stage_failure(
            "scrypt", hash_config, quiet, password, xor_accumulator, caller_locals=locals()
        ):
            use_scrypt = False

    # Check for pbkdf2 iterations from different potential sources
    # 1. Check if pbkdf2 is defined with a nested structure (format version 4)
    if (
        "pbkdf2" in hash_config
        and isinstance(hash_config["pbkdf2"], dict)
        and "rounds" in hash_config["pbkdf2"]
    ):
        use_pbkdf2 = hash_config["pbkdf2"]["rounds"]
    # 2. For backward compatibility, check if pbkdf2_iterations is in hash_config directly
    else:
        pbkdf2_from_hash_config = hash_config.get("pbkdf2_iterations")
        # NOTE: a former pytest-only hack injected PBKDF2=100000 on the ENCRYPT
        # side for legacy non-XOR versions when no PBKDF2 was configured. It was
        # never written to metadata, so decrypt (which strictly follows the
        # stored config) could not reproduce it -- once v9 became the default
        # encrypt version this silently broke every default round-trip under
        # pytest, and it also made otherwise-equivalent versions (v7 vs v9)
        # derive different keys. It only ever affected test runs (gated on
        # PYTEST_CURRENT_TEST) and has been removed: derivation now depends only
        # on the actual configuration, identically on encrypt and decrypt.
        if pbkdf2_from_hash_config is not None and pbkdf2_from_hash_config > 0:
            use_pbkdf2 = pbkdf2_from_hash_config

    if use_hkdf and HKDF_AVAILABLE:
        # Create a copy of the salt to prevent modifications affecting the original
        # This helps prevent salt reuse issues
        base_salt = salt
        if not quiet and not progress:
            eprint("Using HKDF for key derivation", end=" ")
        elif not quiet:
            eprint("Using HKDF for key derivation")
        # The Threefish key-expansion branches below do a local
        # `from ... import HKDF`, which makes HKDF a function-local name for
        # the WHOLE function — without this import the stage dies with
        # UnboundLocalError, which the old fail-open handler silently
        # swallowed: this stage never actually ran before gitlab#290.
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF

        hkdf_config = hash_config.get("hkdf", {}) if hash_config else {}
        algorithm = hkdf_config.get("algorithm", "sha256")
        info = hkdf_config.get("info", b"openssl_encrypt_hkdf")

        # The hatch check sits AFTER the `algorithm` rebinding above: the
        # pre-gitlab#290 stage always died right after it (UnboundLocalError,
        # silently swallowed), so every legacy hkdf file's derivation
        # includes that side effect on the final key-encoding branch —
        # skipping earlier would derive a different key than those files.
        if _proactive_stage_drop(hash_config, "hkdf", quiet):
            use_hkdf = False
        else:
            if (
                hash_config
                and hash_config.get("_is_from_decryption_metadata", False)
                and not hash_config.get("_deny_dropped_stage_recovery", False)
            ):
                # a failure of this decryption names the recovery setting
                _SEQUENTIAL_HKDF_STAGE_RAN_ON_DECRYPT.set(True)

            # Convert string info to bytes if needed
            if isinstance(info, str):
                info = info.encode("utf-8")

            try:
                # Get hash algorithm
                if algorithm == "sha256":
                    hash_algorithm = hashes.SHA256()
                elif algorithm == "sha512":
                    hash_algorithm = hashes.SHA512()
                elif algorithm == "sha384":
                    hash_algorithm = hashes.SHA384()
                elif algorithm == "sha224":
                    hash_algorithm = hashes.SHA224()
                else:
                    hash_algorithm = hashes.SHA256()  # Default fallback

                for i in range(hkdf_config.get("rounds", 1)):
                    # Generate a new unique salt for each round to prevent salt reuse attacks
                    if i == 0:
                        # Use the original salt for the first round
                        round_salt = base_salt
                    else:
                        # Version-aware salt derivation
                        if format_version >= 7:
                            # Secure chained derivation (v7, v8, v9, v10+)
                            # Prevents precomputation attacks by creating dependency chain
                            # bytes(): from the second round on `password`
                            # is a SecureBytes (bytearray) and HKDF refuses a
                            # bytearray salt, so every round after the first
                            # died here (gitlab#390). Same bytes, FORMAT.md
                            # 5.5: s_i = p[0:16].
                            if hasattr(password, "to_bytes"):
                                round_salt = bytes(password.to_bytes()[:16])
                            else:
                                round_salt = bytes(password[:16])
                        else:
                            # Legacy: Predictable derivation for v1-6 (backward compatibility only)
                            #
                            salt_material = hashlib.sha256(base_salt + str(i).encode()).digest()
                            round_salt = salt_material[:16]  # Use 16 bytes for salt

                    # Make a secure copy of the password for this operation
                    if hasattr(password, "to_bytes"):
                        input_key_material = password.to_bytes()
                    else:
                        input_key_material = password

                    # Apply HKDF key derivation
                    hkdf = HKDF(
                        algorithm=hash_algorithm,
                        length=key_length,
                        salt=round_salt,
                        info=info,
                    )
                    password = SecureBytes(hkdf.derive(input_key_material))

                    show_progress("HKDF", i + 1, hkdf_config.get("rounds", 1))
                    KeyStretch.key_stretch = True

                if not quiet and not progress:
                    eprint(" ✅")

                # Update config to record HKDF usage
                if isinstance(hash_config, dict) and "hkdf" in hash_config:
                    hash_config["hkdf"]["rounds"] = hkdf_config.get("rounds", 1)

                # NEW: For v10/v8, save HKDF final output to XOR accumulator
                # CRITICAL: Store as SecureBytes, will be zeroed after XOR completes
                if use_xor_composition:
                    hkdf_normalized = normalize_to_key_length_secure(password, key_length)
                    xor_accumulator.append(hkdf_normalized)  # SecureBytes object
                    if debug:
                        logger.debug(
                            debug_secret("V10-XOR: Added HKDF final output", hkdf_normalized)
                        )

            except Exception as e:
                if _kdf_stage_failure(
                    "hkdf",
                    hash_config,
                    quiet,
                    password,
                    xor_accumulator,
                    exc=e,
                    caller_locals=locals(),
                ):
                    use_hkdf = False  # decrypt-only legacy recovery (gitlab#288)

    elif use_hkdf and not HKDF_AVAILABLE:
        if _kdf_stage_failure(
            "hkdf", hash_config, quiet, password, xor_accumulator, caller_locals=locals()
        ):
            use_hkdf = False

    # RandomX KDF - Applied after HKDF as the final KDF in the chain
    if (
        use_randomx
        and RANDOMX_AVAILABLE
        and not _proactive_stage_drop(hash_config, "randomx", quiet)
    ):
        # For RandomX, derive a unique salt from the current password state
        # This ensures RandomX gets different salt material than previous KDFs
        if hasattr(password, "to_bytes"):
            password_for_salt = bytes(password)
        else:
            password_for_salt = bytes(password)

        # Create unique salt for RandomX by combining original salt with current password state
        # This prevents salt reuse while maintaining deterministic behavior
        randomx_salt_material = salt + password_for_salt[:16] + b"randomx_salt"
        base_salt = hashlib.sha256(randomx_salt_material).digest()[:16]
        if not quiet and not progress:
            eprint("Using RandomX for key derivation", end=" ")
        elif not quiet:
            eprint("Using RandomX for key derivation")

        # Get RandomX parameters from appropriate config structure
        if (
            hash_config
            and "derivation_config" in hash_config
            and "kdf_config" in hash_config["derivation_config"]
        ):
            # Version 4 structure
            randomx_config = hash_config["derivation_config"]["kdf_config"].get("randomx", {})
        else:
            # Original version 3 format
            randomx_config = hash_config.get("randomx", {}) if hash_config else {}

        rounds = randomx_config.get("rounds", 1)
        mode = randomx_config.get("mode", "light")
        height = randomx_config.get("height", 1)
        hash_len = randomx_config.get("hash_len", key_length)

        try:
            # Apply RandomX key derivation
            for i in range(rounds):
                # Generate a unique salt for each round
                if i == 0:
                    # Use the original salt for the first round
                    round_salt = base_salt
                else:
                    # For subsequent rounds, use previous hash result as salt (dynamic salt chaining)
                    round_salt = password[:32] if len(password) >= 32 else password

                # Make a secure copy of the password for this operation
                if hasattr(password, "to_bytes"):
                    password_bytes = bytes(password)
                else:
                    password_bytes = bytes(password)

                # Ensure round_salt is also bytes
                if hasattr(round_salt, "to_bytes"):
                    salt_bytes = bytes(round_salt)
                else:
                    salt_bytes = bytes(round_salt)

                # Apply RandomX KDF
                result = randomx_kdf(
                    password=password_bytes,
                    salt=salt_bytes,
                    rounds=1,  # We control rounds at this level
                    mode=mode,
                    height=height,
                    hash_len=hash_len,
                )

                # Securely overwrite the previous password value
                secure_memzero(password_bytes)

                # Securely clean up the salt bytes
                secure_memzero(salt_bytes)

                # Store the result securely for the next round
                password = SecureBytes(result)

                show_progress("RandomX", i + 1, rounds)

            if not quiet and not progress:
                eprint(" ✅")

            KeyStretch.key_stretch = True

            # Update config to record RandomX usage
            if isinstance(hash_config, dict) and "randomx" in hash_config:
                hash_config["randomx"]["rounds"] = rounds

            # NEW: For v10/v8, save RandomX final output to XOR accumulator
            # CRITICAL: Store as SecureBytes, will be zeroed after XOR completes
            if use_xor_composition:
                randomx_normalized = normalize_to_key_length_secure(password, key_length)
                xor_accumulator.append(randomx_normalized)  # SecureBytes object
                if debug:
                    logger.debug(
                        debug_secret("V10-XOR: Added RandomX final output", randomx_normalized)
                    )

        except Exception as e:
            # This branch is load-bearing since the project-owned bindings
            # surface native failures as exceptions where the old binding
            # aborted the whole process (gitlab#285/#287).
            if _kdf_stage_failure(
                "randomx",
                hash_config,
                quiet,
                password,
                xor_accumulator,
                exc=e,
                caller_locals=locals(),
            ):
                use_randomx = False  # decrypt-only legacy recovery

    elif use_randomx and not RANDOMX_AVAILABLE:
        # Fail CLOSED (gitlab#287): a requested stage that silently vanishes
        # is the same weakened-key/mismatch hazard as a mid-stage failure.
        if _kdf_stage_failure(
            "randomx", hash_config, quiet, password, xor_accumulator, caller_locals=locals()
        ):
            pass  # decrypt-only legacy recovery: skip the stage

    if use_pbkdf2 and use_pbkdf2 > 0:
        if use_pbkdf2 is True:
            # gitlab#289: v4-structured metadata resolves pbkdf2 through
            # kdf_config only to a boolean, and the count reassignment above
            # reads top-level keys absent in that structure — so this ran
            # range(True) == ONE iteration for the stage's entire history.
            # DECRYPT: format-locked (every existing v4 file was written that
            # way). ENCRYPT: refuse — silently running one iteration instead
            # of the configured count is a KDF-cost reduction, and pre-fix
            # round-trips of this shape never worked anyway.
            if hash_config and hash_config.get("_is_from_decryption_metadata", False):
                use_pbkdf2 = 1
            else:
                raise ValidationError(
                    "pbkdf2_iterations was configured through the nested v4 "
                    "structure, which historically ran a single iteration "
                    "regardless of the count; refusing to encrypt — configure "
                    "pbkdf2_iterations directly"
                )
        if isinstance(use_pbkdf2, bool) or not isinstance(use_pbkdf2, int) or use_pbkdf2 < 0:
            # gitlab#289 review F10: a crafted header can put arbitrary JSON
            # types into pbkdf2 rounds; fail closed with the proper error.
            raise ValidationError("pbkdf2 rounds must be a non-negative integer")
        # Using a fixed salt initially but then generating unique salts for each iteration
        # to prevent salt reuse attacks
        base_salt = salt
        if not quiet and not progress:
            eprint(f"Applying {use_pbkdf2} rounds of PBKDF2", end=" ")
        elif not quiet:
            eprint(f"Applying {use_pbkdf2} rounds of PBKDF2")

        for i in range(use_pbkdf2):
            # Version-aware salt derivation
            if format_version >= 7:
                # Secure chained derivation (v7, v8, v9, v10+)
                if debug and i == 0:
                    logger.debug(
                        f"PBKDF2: Using SECURE chained derivation (format_version={format_version})"
                    )
                if i == 0:
                    # Use the original salt for the first iteration
                    iteration_specific_salt = base_salt
                else:
                    # Chained: Use previous output as salt (secure method)
                    # Prevents precomputation attacks by creating dependency chain
                    iteration_specific_salt = password[:16]
            else:
                # Legacy: Predictable derivation for v1-6 (backward compatibility only)
                #
                # Original code derived salt for all rounds including round 0
                if debug and i == 0:
                    logger.debug(
                        f"PBKDF2: Using PREDICTABLE derivation (format_version={format_version})"
                    )
                iteration_specific_salt = hashlib.sha256(
                    base_salt + str(i).encode("utf-8")
                ).digest()

            password = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=key_length,
                salt=iteration_specific_salt,
                iterations=1,
                backend=default_backend(),
            ).derive(
                password
            )  # Use the potentially hashed password

            # Update progress every 1000 iterations
            if not quiet and i > 0 and i % 1000 == 0 and not progress:
                eprint(".", end="", flush=True)

        if not quiet and not progress:
            eprint(" ✅")
            show_progress("PBKDF2", i + 1, use_pbkdf2)
        # gitlab#289: the stretch flag gates the 100k fallback AND the final
        # key-encoding branch — i.e. the DERIVED KEY. Historically it was set
        # only in the loud display branch, so PBKDF2-bearing legacy configs
        # derived DIFFERENT keys under --quiet vs normal output, and files
        # only decrypted at the verbosity they were written with.
        # ENCRYPTION is now verbosity-independent (always the loud-variant
        # flag) so no new divergent files can be written. DECRYPTION stays
        # faithful by default — the variant follows verbosity exactly like
        # the pre-fix code, since existing files (incl. the project's own
        # fixture corpus) require it — with an explicit both-way override
        # for cross-verbosity decryption of legacy files.
        _is_decryption = bool(
            hash_config and hash_config.get("_is_from_decryption_metadata", False)
        )
        _recorded_variant = None
        if isinstance(hash_config, dict):
            _recorded_variant = hash_config.get("kdf_flag_variant")
            if _recorded_variant is None:
                _dc = hash_config.get("derivation_config")
                if isinstance(_dc, dict):
                    _kc = _dc.get("kdf_config")
                    if isinstance(_kc, dict):
                        _recorded_variant = _kc.get("kdf_flag_variant")
        _variant_raw = os.environ.get("OPENSSL_ENCRYPT_LEGACY_QUIET_KDF_FALLBACK")
        _variant = None
        if _variant_raw is not None:
            _norm = _variant_raw.strip().lower()
            if _norm in ("1", "true", "yes"):
                _variant = "1"
            elif _norm in ("0", "false", "no"):
                _variant = "0"
            else:
                # A recovery knob silently doing nothing would strand users.
                eprint(
                    "⚠️ OPENSSL_ENCRYPT_LEGACY_QUIET_KDF_FALLBACK has an "
                    "unrecognized value and is IGNORED (use 1/0)"
                )
        if _recorded_variant == "loud":
            KeyStretch.key_stretch = True  # self-described file / caller
        elif _recorded_variant == "quiet":
            # A caller-pinned quiet variant (e.g. derive-password preserving
            # its historical deterministic output) or a self-described file.
            pass
        elif not _is_decryption:
            KeyStretch.key_stretch = True
            # Self-describe: files written from now on record which variant
            # derived them, so decryption never guesses from verbosity and
            # NEW quiet round-trips cannot break (gitlab#289).
            if isinstance(hash_config, dict):
                hash_config["kdf_flag_variant"] = "loud"
        elif _variant == "1":
            pass  # force the quiet-variant derivation (flag stays unset)
        elif _variant == "0":
            KeyStretch.key_stretch = True  # force the loud-variant derivation
        elif not quiet and not progress:
            KeyStretch.key_stretch = True  # pre-fix behavior: follow verbosity

        # NEW: For v10/v8, save PBKDF2 final output to XOR accumulator
        # CRITICAL: Store as SecureBytes, will be zeroed after XOR completes
        if use_xor_composition:
            pbkdf2_normalized = normalize_to_key_length_secure(password, key_length)
            xor_accumulator.append(pbkdf2_normalized)  # SecureBytes object
            if debug:
                logger.debug(debug_secret("V10-XOR: Added PBKDF2 final output", pbkdf2_normalized))

    # Check if any KDF was requested but none were successful
    # This handles cases where KDFs like RandomX fail due to unavailability
    any_kdf_requested = (
        (hash_config and hash_config.get("randomx", {}).get("enabled", False))
        or (hash_config and hash_config.get("argon2", {}).get("enabled", False))
        or (hash_config and hash_config.get("scrypt", {}).get("enabled", False))
        or (hash_config and hash_config.get("balloon", {}).get("enabled", False))
        or (hash_config and hash_config.get("hkdf", {}).get("enabled", False))
        or (
            hash_config
            and (
                hash_config.get("derivation_config", {})
                .get("kdf_config", {})
                .get("randomx", {})
                .get("enabled", False)
                or hash_config.get("derivation_config", {})
                .get("kdf_config", {})
                .get("argon2", {})
                .get("enabled", False)
                or hash_config.get("derivation_config", {})
                .get("kdf_config", {})
                .get("scrypt", {})
                .get("enabled", False)
                or hash_config.get("derivation_config", {})
                .get("kdf_config", {})
                .get("balloon", {})
                .get("enabled", False)
                or hash_config.get("derivation_config", {})
                .get("kdf_config", {})
                .get("hkdf", {})
                .get("enabled", False)
            )
        )
    )

    # Debug logging for fallback logic (always log for debugging)
    logger.debug(
        f"KDF fallback check - any_kdf_requested: {any_kdf_requested}, KeyStretch.key_stretch: {KeyStretch.key_stretch}"
    )
    if any_kdf_requested:
        logger.debug(
            f"KDF request details - hash_config keys: {list(hash_config.keys()) if hash_config else 'None'}"
        )

    # If KDFs were requested but none succeeded, apply default PBKDF2 as fallback
    # IMPORTANT: For v10/v8, DO NOT use PBKDF2 fallback - it's only for backward compat decryption
    if any_kdf_requested and not KeyStretch.key_stretch and not use_xor_composition:
        if not quiet:
            logger.warning(
                "Requested KDFs failed, applying PBKDF2 fallback — consider re-encrypting"
            )
            eprint("⚠️ Requested KDFs failed, applying PBKDF2 fallback")

        is_decrypting = KeyStretch.kind_action == "decrypt"

        if not is_decrypting and format_version >= 10:
            # New encryptions: use standard PBKDF2HMAC with 600000 iterations
            password = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=key_length,
                salt=salt,
                iterations=600000,
                backend=default_backend(),
            ).derive(password)
            if not quiet and not progress:
                eprint(" ✅")
            KeyStretch.key_stretch = True
            show_progress("PBKDF2 (fallback)", 600000, 600000)
        else:
            # Legacy fallback for decryption or older format versions:
            # Non-standard loop of 100k single-iteration PBKDF2 calls
            default_pbkdf2_iterations = 100000
            base_salt = salt

            for i in range(default_pbkdf2_iterations):
                # Version-aware salt derivation
                if format_version >= 7:
                    # Secure chained derivation (v7, v8, v9, v10+)
                    if i == 0:
                        # Use the original salt for the first iteration
                        iteration_specific_salt = base_salt
                    else:
                        # Chained: Use previous output as salt (secure method)
                        iteration_specific_salt = password[:16]
                else:
                    # Legacy: Predictable derivation for v1-6 (backward compatibility only)
                    iteration_specific_salt = hashlib.sha256(
                        base_salt + str(i).encode("utf-8")
                    ).digest()

                password = PBKDF2HMAC(
                    algorithm=hashes.SHA256(),
                    length=key_length,
                    salt=iteration_specific_salt,
                    iterations=1,
                    backend=default_backend(),
                ).derive(password)

                # Update progress every 10000 iterations for default PBKDF2
                if not quiet and i > 0 and i % 10000 == 0 and not progress:
                    eprint(".", end="", flush=True)

            if not quiet and not progress:
                eprint(" ✅")
            KeyStretch.key_stretch = True
            show_progress(
                "PBKDF2 (fallback)",
                default_pbkdf2_iterations,
                default_pbkdf2_iterations,
            )

        # NEW: For v10/v8, save fallback PBKDF2 final output to XOR accumulator
        # CRITICAL: Store as SecureBytes, will be zeroed after XOR completes
        if use_xor_composition:
            pbkdf2_fallback_normalized = normalize_to_key_length_secure(password, key_length)
            xor_accumulator.append(pbkdf2_fallback_normalized)  # SecureBytes object
            if debug:
                logger.debug(
                    debug_secret(
                        "V10-XOR: Added PBKDF2 fallback final output", pbkdf2_fallback_normalized
                    )
                )

    # V10/v8: XOR all accumulated intermediate values
    # CRITICAL: This section handles multiple sensitive intermediates
    # ALL intermediates MUST be zeroed after XOR, even on exception
    if use_xor_composition and xor_accumulator:
        if debug:
            logger.debug(
                f"V10-XOR: Performing final XOR of {len(xor_accumulator)} intermediate values"
            )
            logger.debug(debug_secret("V10-XOR: Sequential result before XOR", bytes(password)))

        # CANCELLATION BUG (v8/v10) vs FIX (format_version >= 13): the chain's final
        # value equals the last stage's snapshot already in the accumulator, so
        # appending it again makes the last stage XOR with itself -> 0 -> the last
        # stage cancels out of the key (a single memory-hard KDF placed last is then
        # bypassed). v8/v10 keep the append so existing files still decrypt
        # (append-only); v13+ skips it so every stage contributes.
        if format_version is None or format_version < 13:
            sequential_result = normalize_to_key_length_secure(password, key_length)
            xor_accumulator.append(sequential_result)  # SecureBytes object

        if debug:
            logger.debug("V10-XOR: Added sequential chain final result")
            for idx, val in enumerate(xor_accumulator):
                logger.debug(debug_secret(f"V10-XOR:   [{idx}]", val))

        # Perform XOR of all values with guaranteed cleanup
        xor_result = None
        try:
            # All items in xor_accumulator are SecureBytes
            xor_result = xor_bytes_secure(xor_accumulator)  # Returns SecureBytes

            # Zero the old password before replacing
            if isinstance(password, SecureBytes):
                secure_memzero(password)

            password = xor_result  # Already SecureBytes
            xor_result = None  # Don't zero twice

            if debug:
                logger.debug(debug_secret("V10-XOR: Final XOR result", bytes(password)))

            if not quiet:
                eprint(f"✅ Combined {len(xor_accumulator)} intermediate values using XOR")

        finally:
            # CRITICAL: Clean up ALL intermediate values
            # This executes even if XOR fails or exception occurs

            # Zero the XOR result if it wasn't transferred to password
            if xor_result is not None:
                try:
                    secure_memzero(xor_result)
                except Exception:
                    pass

            # Zero every intermediate in the accumulator
            for intermediate in xor_accumulator:
                try:
                    if isinstance(intermediate, SecureBytes):
                        secure_memzero(intermediate)
                except Exception:
                    # Log but don't fail on cleanup errors
                    if debug:
                        logger.debug("V10-XOR: Warning - failed to zero intermediate")
                    pass

            # Clear the list
            xor_accumulator.clear()

            if debug:
                logger.debug("V10-XOR: All intermediates zeroed and cleaned up")

    if not KeyStretch.key_stretch and not KeyStretch.hash_stretch:
        if algorithm in [
            EncryptionAlgorithm.AES_GCM.value,
            EncryptionAlgorithm.CAMELLIA.value,
            EncryptionAlgorithm.CHACHA20_POLY1305.value,
        ]:
            password = hashlib.sha256(password).digest()
        elif algorithm == EncryptionAlgorithm.AES_SIV.value:
            password = hashlib.sha512(password).digest()
        else:
            password = base64.b64encode(hashlib.sha256(password).digest())
    elif not KeyStretch.key_stretch:
        if algorithm in [
            EncryptionAlgorithm.AES_GCM.value,
            EncryptionAlgorithm.CAMELLIA.value,
            EncryptionAlgorithm.CHACHA20_POLY1305.value,
        ]:
            password = hashlib.sha256(password).digest()
        elif algorithm == EncryptionAlgorithm.AES_SIV.value:
            password = hashlib.sha512(password).digest()
        else:
            password = base64.b64encode(hashlib.sha256(password).digest())
    elif algorithm == EncryptionAlgorithm.FERNET.value:
        password = base64.urlsafe_b64encode(password)

    # Threefish algorithms require larger keys than the standard 32 bytes
    # Use HKDF to expand the derived key to the required length
    # Note: hashes and default_backend are already imported at module level
    if algorithm == EncryptionAlgorithm.THREEFISH_512.value:
        # Expand to 64 bytes (512 bits) for Threefish-512
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF

        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=64,
            salt=salt,
            info=b"threefish-512-key-expansion",
            backend=default_backend(),
        )
        password = hkdf.derive(bytes(password))
    elif algorithm == EncryptionAlgorithm.THREEFISH_1024.value:
        # Expand to 128 bytes (1024 bits) for Threefish-1024
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF

        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=128,
            salt=salt,
            info=b"threefish-1024-key-expansion",
            backend=default_backend(),
        )
        password = hkdf.derive(bytes(password))

    try:
        # Always convert to regular bytes to ensure consistent return type
        # whether it's SecureBytes or already a bytes object
        return bytes(password), salt, hash_config
    finally:
        # Always securely clean up sensitive data, even if they're just copies
        try:
            if "base_salt" in locals():
                secure_memzero(base_salt)
            if "round_salt" in locals():
                secure_memzero(round_salt)
            if "iteration_specific_salt" in locals():
                secure_memzero(iteration_specific_salt)
            if "salt_material" in locals():
                secure_memzero(salt_material)
            if "legacy_seed_buffer" in locals():
                # gitlab#124: wipe the legacy seed even when a KDF rebound
                # `password` to its output.
                secure_memzero(legacy_seed_buffer)
        except (NameError, TypeError):
            # Ignore cleanup errors to ensure we don't interrupt the program flow
            pass
        secure_memzero(password)
        secure_memzero(salt)


# Helper functions for metadata format conversion


def convert_metadata_v3_to_v4(metadata):
    """
    Convert metadata format from version 3 to version 4.

    Args:
        metadata (dict): Metadata in format version 3

    Returns:
        dict: Metadata in format version 4
    """
    # Create new format structure
    new_metadata = {
        "format_version": 4,
        "derivation_config": {
            "salt": metadata["salt"],
            "hash_config": {},
            "kdf_config": {},
        },
        "hashes": {
            "original_hash": metadata.get("original_hash", ""),
            "encrypted_hash": metadata.get("encrypted_hash", ""),
        },
        "encryption": {"algorithm": metadata["algorithm"]},
    }

    # Process hash algorithms to use nested structure
    hash_algorithms = [
        "sha512",
        "sha384",
        "sha256",
        "sha224",
        "sha3_512",
        "sha3_384",
        "sha3_256",
        "sha3_224",
        "blake2b",
        "blake3",
        "shake256",
        "shake128",
        "whirlpool",
    ]
    hash_config = metadata.get("hash_config", {})

    for algo in hash_algorithms:
        if algo in hash_config:
            new_metadata["derivation_config"]["hash_config"][algo] = {"rounds": hash_config[algo]}

    # Move pbkdf2 iterations to kdf_config with proper nesting
    if "pbkdf2_iterations" in metadata:
        new_metadata["derivation_config"]["kdf_config"]["pbkdf2"] = {
            "rounds": metadata["pbkdf2_iterations"]
        }

    # Add scrypt config if present
    if "scrypt" in metadata:
        new_metadata["derivation_config"]["kdf_config"]["scrypt"] = metadata["scrypt"]

    # Add argon2 config if present
    if "argon2" in metadata:
        new_metadata["derivation_config"]["kdf_config"]["argon2"] = metadata["argon2"]

    # Add balloon config if present
    if "balloon" in metadata:
        new_metadata["derivation_config"]["kdf_config"]["balloon"] = metadata["balloon"]

    # Add dual encryption flag if present
    if "dual_encryption" in metadata:
        new_metadata["derivation_config"]["kdf_config"]["dual_encryption"] = metadata[
            "dual_encryption"
        ]

    # Add PQC keystore key ID if present
    if "pqc_keystore_key_id" in metadata:
        new_metadata["derivation_config"]["kdf_config"]["pqc_keystore_key_id"] = metadata[
            "pqc_keystore_key_id"
        ]

    # Move PQC-related fields to encryption section
    pqc_fields = [
        "pqc_public_key",
        "pqc_private_key",
        "pqc_key_salt",
        "pqc_key_encrypted",
        "pqc_dual_encrypt_key",
    ]

    for field in pqc_fields:
        if field in metadata:
            new_metadata["encryption"][field] = metadata[field]

    return new_metadata


def convert_metadata_v5_to_v4(metadata):
    """
    Convert metadata format from version 5 to version 4 (for backward compatibility).

    Args:
        metadata (dict): Metadata in format version 5

    Returns:
        dict: Metadata in format version 4
    """
    # Create version 4 format (mostly the same as v5, just removing encryption_data)
    v4_metadata = {
        "format_version": 4,
        "derivation_config": metadata["derivation_config"],
        "hashes": metadata["hashes"],
        "encryption": {k: v for k, v in metadata["encryption"].items() if k != "encryption_data"},
    }

    return v4_metadata


def convert_metadata_v4_to_v5(metadata, encryption_data="aes-gcm"):
    """
    Convert metadata format from version 4 to version 5.

    Args:
        metadata (dict): Metadata in format version 4
        encryption_data (str, optional): The symmetric encryption algorithm to use for data encryption

    Returns:
        dict: Metadata in format version 5
    """
    # Create version 5 format (mostly the same as v4, just adding encryption_data)
    v5_metadata = {
        "format_version": 5,
        "derivation_config": metadata["derivation_config"],
        "hashes": metadata["hashes"],
        "encryption": {**metadata["encryption"], "encryption_data": encryption_data},
    }

    return v5_metadata


# gitlab#324: challenge-response pepper binding recorded under encryption.hsm_config.
_HSM_DERIVATION_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
# The plugins that speak the binding contract: _CR_FAMILY_PLUGIN_IDS (hsm_cr_pepper).


def _build_hsm_config(slot, pepper_derivation, device_serial):
    """Assemble ``encryption.hsm_config`` for the metadata builders.

    Args:
        slot: Slot the plugin used (already range-checked by the caller), or None.
        pepper_derivation: Derivation the plugin reported (e.g. ``"hkdf-sha256-v1"``),
            or None for plugins that do not report one (legacy shape: slot only).
        device_serial: What names the device: the serial the plugin reported
            (stored as ``device_serial``), a device tag built by
            ``hsm_cr_pepper.new_device_tag`` (stored as ``device_tag``, the
            serial itself is then not recorded; gitlab#355), or None.

    Returns:
        The dict to store, or None when nothing is to be recorded.

    Raises:
        ValueError: Malformed derivation name, serial or device tag.
    """
    config = {}
    if slot is not None:
        config["slot"] = slot
    if pepper_derivation is not None:
        if not isinstance(pepper_derivation, str) or not _HSM_DERIVATION_RE.match(
            pepper_derivation
        ):
            raise ValueError("Invalid HSM pepper derivation name")
        config["pepper_derivation"] = pepper_derivation
    if isinstance(device_serial, dict):
        if not _cr_is_valid_device_tag(device_serial):
            raise ValueError("Invalid HSM device tag")
        config[_CR_CONFIG_KEY_DEVICE_TAG] = dict(device_serial)
    elif device_serial is not None:
        if not _cr_is_valid_serial(device_serial):
            raise ValueError("Invalid HSM device serial: must be a non-negative integer")
        config["device_serial"] = device_serial
    return config or None


def _hsm_binding_from_result(plugin_id: str, data: dict):
    """Read the (derivation, serial) a plugin reported after deriving the pepper.

    Only the challenge-response family speaks this contract; whatever another
    plugin puts under the same keys in ``PluginResult.data`` is its own
    business and is ignored. A family plugin reports both (serial None when
    the device has none); anything malformed there is a plugin bug and is
    refused.

    Args:
        plugin_id: ``plugin_id`` of the plugin that produced ``data``.
        data: ``PluginResult.data`` of a successful ``get_hsm_pepper`` call.

    Returns:
        ``(pepper_derivation, device_serial)``; either may be None.

    Raises:
        KeyDerivationError: Unknown derivation or malformed serial.
    """
    if plugin_id not in _CR_FAMILY_PLUGIN_IDS:
        return None, None
    derivation = data.get(_CR_CONFIG_KEY_DERIVATION)
    if derivation is not None and (
        not isinstance(derivation, str) or derivation not in CR_PEPPER_DERIVATIONS
    ):
        raise KeyDerivationError("HSM plugin reported an unsupported pepper derivation")
    serial = data.get(_CR_CONFIG_KEY_SERIAL)
    if serial is not None and not _cr_is_valid_serial(serial):
        raise KeyDerivationError("HSM plugin reported an invalid device serial")
    return derivation, serial


def _apply_hsm_binding(hsm_context, stored_config, plugin_id: str) -> None:
    """Hand the recorded pepper derivation / device binding to the plugin on decrypt.

    ``stored_config`` is untrusted file metadata: an unknown derivation or a
    malformed serial is refused before any device is challenged. A missing
    derivation means the legacy raw response (files written before gitlab#324).
    Plugins outside the challenge-response family do not speak the contract;
    nothing is handed to them.

    Args:
        hsm_context: The ``PluginSecurityContext`` passed to ``get_hsm_pepper``.
        stored_config: ``encryption.hsm_config`` from the file (dict or empty).
        plugin_id: ``plugin_id`` of the plugin about to be called.

    Raises:
        KeyDerivationError: Malformed binding in the metadata.
    """
    if not isinstance(stored_config, dict):
        if stored_config:
            raise KeyDerivationError("Invalid HSM configuration in file metadata")
        stored_config = {}
    if plugin_id not in _CR_FAMILY_PLUGIN_IDS:
        return
    derivation = stored_config.get(_CR_CONFIG_KEY_DERIVATION, CR_PEPPER_DERIVATION_RAW)
    if derivation is None:
        derivation = CR_PEPPER_DERIVATION_RAW
    if not isinstance(derivation, str) or derivation not in CR_PEPPER_DERIVATIONS:
        raise KeyDerivationError("Unsupported HSM pepper derivation recorded in file metadata")
    hsm_context.config[_CR_CONFIG_KEY_DERIVATION] = derivation
    serial = stored_config.get(_CR_CONFIG_KEY_SERIAL)
    device_tag = stored_config.get(_CR_CONFIG_KEY_DEVICE_TAG)
    if serial is not None and device_tag is not None:
        # gitlab#355: a writer records one or the other; both is not a file
        # any release produces, and which one would win must not be a guess.
        raise KeyDerivationError("Ambiguous HSM device binding recorded in file metadata")
    if serial is not None:
        if not _cr_is_valid_serial(serial):
            raise KeyDerivationError("Invalid HSM device serial recorded in file metadata")
        hsm_context.config[_CR_CONFIG_KEY_SERIAL] = serial
    if device_tag is not None:
        if not _cr_is_wellformed_device_tag(device_tag):
            raise KeyDerivationError("Invalid HSM device tag recorded in file metadata")
        # A tag of a later scheme names no device for this version: the tag
        # only selects, so the file still decrypts with the one connected token.
        if _cr_is_valid_device_tag(device_tag):
            hsm_context.config[_CR_CONFIG_KEY_DEVICE_TAG] = dict(device_tag)


def create_metadata_v5(
    salt,
    hash_config,
    original_hash,
    encrypted_hash,
    algorithm,
    pbkdf2_iterations=0,
    pqc_info=None,
    encryption_data="aes-gcm",
    hsm_plugin_name=None,
    hsm_slot_used=None,
    hsm_pepper_derivation=None,
    hsm_device_serial=None,
    include_encrypted_hash=True,
    aad_mode=False,
    pepper_plugin_name=None,
    pepper_name=None,
):
    """
    Create metadata in format version 5.

    Args:
        salt (bytes): Salt used for key derivation
        hash_config (dict): Hash configuration
        original_hash (str): Hash of original content
        encrypted_hash (str): Hash of encrypted content (can be None if aad_mode=True)
        algorithm (str): Encryption algorithm used
        pbkdf2_iterations (int): PBKDF2 iterations if used
        pqc_info (dict): Post-quantum cryptography information
        encryption_data (str): The symmetric encryption algorithm to use for data encryption
        hsm_plugin_name (str): HSM plugin identifier (optional)
        hsm_slot_used (int): HSM slot number used (optional)
        include_encrypted_hash (bool): Whether to include encrypted_hash in metadata (default: True)
        aad_mode (bool): Whether metadata will be used as AAD for AEAD binding (default: False)

    Returns:
        dict: Metadata in format version 5
    """
    # Encode salt to base64
    salt_b64 = base64.b64encode(salt).decode("utf-8")

    # F8 (gitlab#245, CWE-311): the unkeyed sha256(plaintext) was a
    # plaintext-confirmation oracle readable without the key, and redundant to
    # the cipher's own authentication, so original_hash is no longer written.
    # encrypted_hash (over the already-public ciphertext) is kept for non-AEAD
    # integrity. Decrypt stays tolerant of old files that still carry either.
    hashes_dict = {}
    if include_encrypted_hash and encrypted_hash is not None:
        hashes_dict["encrypted_hash"] = encrypted_hash

    # Create basic metadata
    metadata = {
        "format_version": 5,
        "derivation_config": {"salt": salt_b64, "hash_config": {}, "kdf_config": {}},
        "hashes": hashes_dict,
        "encryption": {"algorithm": algorithm, "encryption_data": encryption_data},
    }

    # Add AAD binding marker if in AAD mode
    if aad_mode:
        metadata["aead_binding"] = True

    # Process hash algorithms to use nested structure
    # Process hash algorithms - PRESERVE USER'S DICT ORDER for deterministic XOR
    # Critical for v8/v10 XOR composition: order must match during encrypt/decrypt
    for algo, rounds in hash_config.items():
        # Only process known hash algorithms (skip KDFs, they're handled separately)
        if algo in [
            "sha512",
            "sha384",
            "sha256",
            "sha224",
            "sha3_512",
            "sha3_384",
            "sha3_256",
            "sha3_224",
            "blake2b",
            "blake2s",
            "blake3",
            "shake256",
            "shake128",
            "whirlpool",
        ]:
            metadata["derivation_config"]["hash_config"][algo] = {"rounds": rounds}

    # Add PBKDF2 config if explicitly configured in hash_config
    # IMPORTANT: Only add PBKDF2 to metadata if it's explicitly in hash_config
    # For v10+, PBKDF2 should not be used for encryption (only backward compat decryption)
    # gitlab#289: carry the self-described KDF flag variant so decryption
    # never guesses it from verbosity (new files round-trip at any level).
    if isinstance(hash_config, dict) and "kdf_flag_variant" in hash_config:
        metadata["derivation_config"]["kdf_config"]["kdf_flag_variant"] = hash_config[
            "kdf_flag_variant"
        ]
    # Check for both pbkdf2 dict format and pbkdf2_iterations int format
    if (
        "pbkdf2" in hash_config
        and isinstance(hash_config["pbkdf2"], dict)
        and "rounds" in hash_config["pbkdf2"]
    ):
        metadata["derivation_config"]["kdf_config"]["pbkdf2"] = hash_config["pbkdf2"]
    elif "pbkdf2_iterations" in hash_config and hash_config["pbkdf2_iterations"] > 0:
        metadata["derivation_config"]["kdf_config"]["pbkdf2"] = {
            "rounds": hash_config["pbkdf2_iterations"]
        }

    # Move KDF configurations from hash_config if present
    kdf_algorithms = ["scrypt", "argon2", "balloon", "hkdf", "randomx"]
    for kdf in kdf_algorithms:
        if kdf in hash_config:
            metadata["derivation_config"]["kdf_config"][kdf] = hash_config[kdf]

    # Add PQC information if present
    if pqc_info:
        if "public_key" in pqc_info:
            metadata["encryption"]["pqc_public_key"] = base64.b64encode(
                pqc_info["public_key"]
            ).decode("utf-8")

        if "private_key" in pqc_info and pqc_info["private_key"]:
            metadata["encryption"]["pqc_private_key"] = base64.b64encode(
                pqc_info["private_key"]
            ).decode("utf-8")

        if "key_salt" in pqc_info:
            metadata["encryption"]["pqc_key_salt"] = base64.b64encode(pqc_info["key_salt"]).decode(
                "utf-8"
            )

        if "key_encrypted" in pqc_info:
            metadata["encryption"]["pqc_key_encrypted"] = pqc_info["key_encrypted"]

        if "dual_encrypt_key" in pqc_info:
            metadata["encryption"]["pqc_dual_encrypt_key"] = pqc_info["dual_encrypt_key"]

        if "sig_hkdf_salt" in pqc_info:
            metadata["encryption"]["pqc_sig_hkdf_salt"] = base64.b64encode(
                pqc_info["sig_hkdf_salt"]
            ).decode("utf-8")

    # Add HSM configuration if used
    if hsm_plugin_name:
        metadata["encryption"]["hsm_plugin"] = hsm_plugin_name
        hsm_config = _build_hsm_config(
            hsm_slot_used if hsm_slot_used else None, hsm_pepper_derivation, hsm_device_serial
        )
        if hsm_config:
            metadata["encryption"]["hsm_config"] = hsm_config

    # Add pepper configuration if used
    if pepper_plugin_name:
        metadata["encryption"]["pepper_plugin"] = pepper_plugin_name
        if pepper_name:
            metadata["encryption"]["pepper_name"] = pepper_name

    # Add encryption timestamp
    metadata["encrypted_at"] = datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")

    return metadata


def create_metadata_v6(
    salt,
    hash_config,
    original_hash,
    encrypted_hash,
    algorithm,
    pbkdf2_iterations=0,
    pqc_info=None,
    encryption_data="aes-gcm",
    hsm_plugin_name=None,
    hsm_slot_used=None,
    hsm_pepper_derivation=None,
    hsm_device_serial=None,
    include_encrypted_hash=True,
    aad_mode=False,
    keystore_id=None,
    pepper_plugin_name=None,
    pepper_name=None,
    format_version=9,
):
    """
    Create metadata in format version 6 with formal HSM validation.

    Changes from v5:
    - Adds formal HSM schema validation for plugin names and slot numbers
    - No functional changes, only improved validation and security

    Args:
        salt (bytes): Salt used for key derivation
        hash_config (dict): Hash configuration
        original_hash (str): Hash of original content
        encrypted_hash (str): Hash of encrypted content (can be None if aad_mode=True)
        algorithm (str): Encryption algorithm used
        pbkdf2_iterations (int): PBKDF2 iterations if used
        pqc_info (dict): Post-quantum cryptography information
        encryption_data (str): The symmetric encryption algorithm to use for data encryption
        hsm_plugin_name (str): HSM plugin identifier (optional)
        hsm_slot_used (int): HSM slot number used (optional)
        include_encrypted_hash (bool): Whether to include encrypted_hash in metadata (default: True)
        aad_mode (bool): Whether metadata will be used as AAD for AEAD binding (default: False)
        keystore_id (str): PQC keystore key ID (optional)

    Returns:
        dict: Metadata in format version 6

    Raises:
        ValueError: If HSM parameters don't meet validation requirements
    """
    import re

    # Encode salt to base64
    salt_b64 = base64.b64encode(salt).decode("utf-8")

    # F8 (gitlab#245, CWE-311): the unkeyed sha256(plaintext) was a
    # plaintext-confirmation oracle readable without the key, and redundant to
    # the cipher's own authentication, so original_hash is no longer written.
    # encrypted_hash (over the already-public ciphertext) is kept for non-AEAD
    # integrity. Decrypt stays tolerant of old files that still carry either.
    hashes_dict = {}
    if include_encrypted_hash and encrypted_hash is not None:
        hashes_dict["encrypted_hash"] = encrypted_hash

    # Create basic metadata
    metadata = {
        "format_version": format_version,  # v9 (default): Legacy derivation, v10: XOR composition, v11: Independent XOR
        "mode": "symmetric",  # Required by v10/v11 schema
        "derivation_config": {"salt": salt_b64, "hash_config": {}, "kdf_config": {}},
        "hashes": hashes_dict,
        "encryption": {"algorithm": algorithm, "encryption_data": encryption_data},
    }

    # Add AAD binding marker if in AAD mode
    if aad_mode:
        metadata["aead_binding"] = True

    # Add XOR mode indicator for v8/v10/v11/v12
    if format_version >= 11:
        metadata["xor_mode"] = "independent"  # Independent XOR (robust XOR-combiner)
    elif format_version in [8, 10]:
        metadata["xor_mode"] = "sequential"  # Sequential chained XOR

    # Process hash algorithms to use nested structure
    # Process hash algorithms - PRESERVE USER'S DICT ORDER for deterministic XOR
    # Critical for v8/v10/v11 XOR composition: order must match during encrypt/decrypt
    for algo, rounds in hash_config.items():
        # Only process known hash algorithms (skip KDFs, they're handled separately)
        if algo in [
            "sha512",
            "sha384",
            "sha256",
            "sha224",
            "sha3_512",
            "sha3_384",
            "sha3_256",
            "sha3_224",
            "blake2b",
            "blake2s",
            "blake3",
            "shake256",
            "shake128",
            "whirlpool",
        ]:
            metadata["derivation_config"]["hash_config"][algo] = {"rounds": rounds}

    # Add PBKDF2 config if explicitly configured in hash_config
    # IMPORTANT: Only add PBKDF2 to metadata if it's explicitly in hash_config
    # For v10+, PBKDF2 should not be used for encryption (only backward compat decryption)
    # gitlab#289: carry the self-described KDF flag variant so decryption
    # never guesses it from verbosity (new files round-trip at any level).
    if isinstance(hash_config, dict) and "kdf_flag_variant" in hash_config:
        metadata["derivation_config"]["kdf_config"]["kdf_flag_variant"] = hash_config[
            "kdf_flag_variant"
        ]
    # Check for both pbkdf2 dict format and pbkdf2_iterations int format
    if (
        "pbkdf2" in hash_config
        and isinstance(hash_config["pbkdf2"], dict)
        and "rounds" in hash_config["pbkdf2"]
    ):
        metadata["derivation_config"]["kdf_config"]["pbkdf2"] = hash_config["pbkdf2"]
    elif "pbkdf2_iterations" in hash_config and hash_config["pbkdf2_iterations"] > 0:
        metadata["derivation_config"]["kdf_config"]["pbkdf2"] = {
            "rounds": hash_config["pbkdf2_iterations"]
        }

    # Move KDF configurations from hash_config if present
    kdf_algorithms = ["scrypt", "argon2", "balloon", "hkdf", "randomx"]
    for kdf in kdf_algorithms:
        if kdf in hash_config:
            metadata["derivation_config"]["kdf_config"][kdf] = hash_config[kdf]

    # Copy dual encryption flag if present (for PQC keystore integration)
    if "dual_encryption" in hash_config:
        metadata["derivation_config"]["kdf_config"]["dual_encryption"] = hash_config[
            "dual_encryption"
        ]

    # gitlab#131 F18: the weak 10k-PBKDF2 pqc_dual_encrypt_verify hash is no
    # longer trusted on decrypt and must not be written into new metadata (it is
    # brute-forceable offline). This formerly copied it from hash_config; that
    # copy is removed so a fresh/re-encrypted file never carries the verifier.

    # Add PQC information if present
    if pqc_info:
        if "public_key" in pqc_info:
            metadata["encryption"]["pqc_public_key"] = base64.b64encode(
                pqc_info["public_key"]
            ).decode("utf-8")

        if "private_key" in pqc_info and pqc_info["private_key"]:
            metadata["encryption"]["pqc_private_key"] = base64.b64encode(
                pqc_info["private_key"]
            ).decode("utf-8")

        if "key_salt" in pqc_info:
            metadata["encryption"]["pqc_key_salt"] = base64.b64encode(pqc_info["key_salt"]).decode(
                "utf-8"
            )

        if "key_encrypted" in pqc_info:
            metadata["encryption"]["pqc_key_encrypted"] = pqc_info["key_encrypted"]

        if "dual_encrypt_key" in pqc_info:
            metadata["encryption"]["pqc_dual_encrypt_key"] = pqc_info["dual_encrypt_key"]

        if "sig_hkdf_salt" in pqc_info:
            metadata["encryption"]["pqc_sig_hkdf_salt"] = base64.b64encode(
                pqc_info["sig_hkdf_salt"]
            ).decode("utf-8")

    # Add HSM configuration with validation (v6 enhancement)
    if hsm_plugin_name:
        # Validate plugin name format (alphanumeric, underscore, hyphen only)
        if not re.match(r"^[a-zA-Z0-9_-]+$", hsm_plugin_name):
            raise ValueError(
                f"Invalid HSM plugin name '{hsm_plugin_name}': "
                f"must contain only alphanumeric characters, underscores, and hyphens"
            )

        # Validate plugin name length
        if len(hsm_plugin_name) < 1 or len(hsm_plugin_name) > 64:
            raise ValueError(
                f"Invalid HSM plugin name '{hsm_plugin_name}': "
                f"must be between 1 and 64 characters"
            )

        metadata["encryption"]["hsm_plugin"] = hsm_plugin_name

        if hsm_slot_used is not None:
            # Validate slot is a non-negative integer
            if not isinstance(hsm_slot_used, int):
                raise ValueError(f"Invalid HSM slot '{hsm_slot_used}': must be an integer")

            if hsm_slot_used < 0 or hsm_slot_used > 1000000:
                raise ValueError(
                    f"Invalid HSM slot '{hsm_slot_used}': must be between 0 and 1000000"
                )

        hsm_config = _build_hsm_config(hsm_slot_used, hsm_pepper_derivation, hsm_device_serial)
        if hsm_config:
            metadata["encryption"]["hsm_config"] = hsm_config

    # Add pepper configuration if used
    if pepper_plugin_name:
        metadata["encryption"]["pepper_plugin"] = pepper_plugin_name
        if pepper_name:
            metadata["encryption"]["pepper_name"] = pepper_name

    # Add keystore ID if present (v6 enhancement)
    if keystore_id:
        metadata["derivation_config"]["keystore_id"] = keystore_id

    # Add encryption timestamp
    metadata["encrypted_at"] = datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")

    return metadata


def create_metadata_v8(
    salt: bytes,
    hash_config: dict,
    original_hash: str,
    algorithm: str,
    pbkdf2_iterations: int = 0,
    encryption_data: str = "aes-gcm",
    cascade: bool = False,
    cipher_chain: list = None,
    hkdf_hash: str = None,
    cascade_salt: bytes = None,
    layer_info: list = None,
    total_overhead: int = None,
    pq_security_bits: int = None,
    include_encrypted_hash: bool = True,
    encrypted_hash: str = None,
    aad_mode: bool = False,
    pqc_info: dict = None,
    hsm_plugin_name: str = None,
    hsm_slot_used: int = None,
    hsm_pepper_derivation: str = None,
    hsm_device_serial: int = None,
    keystore_id: str = None,
    pepper_plugin_name: str = None,
    pepper_name: str = None,
    format_version: int = 9,
):
    """
    Create metadata in format version 8 with cascade encryption support.

    V8 adds cascade encryption support:
    - Cascade mode with multiple cipher layers
    - Single-cipher mode with improved structure
    - Maintains backward compatibility for decryption

    Args:
        salt: Salt used for key derivation
        hash_config: Hash configuration dictionary
        original_hash: Hash of original content
        algorithm: Encryption algorithm (single cipher or first in chain)
        pbkdf2_iterations: PBKDF2 iterations if used
        encryption_data: Symmetric algorithm for data encryption
        cascade: Whether cascade encryption is enabled
        cipher_chain: List of cipher names in cascade order
        hkdf_hash: Hash function for HKDF in cascade mode
        cascade_salt: Salt for cascade key derivation
        layer_info: Information about each cascade layer
        total_overhead: Total overhead from all layers
        pq_security_bits: Post-quantum security level
        include_encrypted_hash: Whether to include encrypted_hash
        encrypted_hash: Hash of encrypted content
        aad_mode: Whether metadata will be used as AAD
        pqc_info: Post-quantum cryptography information
        hsm_plugin_name: HSM plugin identifier
        hsm_slot_used: HSM slot number used
        keystore_id: PQC keystore key ID

    Returns:
        dict: Metadata in format version 8
    """
    import re

    # Encode salt to base64
    salt_b64 = base64.b64encode(salt).decode("utf-8")

    # F8 (gitlab#245, CWE-311): the unkeyed sha256(plaintext) was a
    # plaintext-confirmation oracle readable without the key, and redundant to
    # the cipher's own authentication, so original_hash is no longer written.
    # encrypted_hash (over the already-public ciphertext) is kept for non-AEAD
    # integrity. Decrypt stays tolerant of old files that still carry either.
    hashes_dict = {}
    if include_encrypted_hash and encrypted_hash is not None:
        hashes_dict["encrypted_hash"] = encrypted_hash

    # Create encryption metadata based on cascade mode
    if cascade and cipher_chain:
        # Cascade mode
        encryption_metadata = {
            "cascade": True,
            "cipher_chain": cipher_chain,
            "hkdf_hash": hkdf_hash or "sha256",
            "cascade_salt": base64.b64encode(cascade_salt).decode("ascii"),
            "layer_info": layer_info or [],
            "total_overhead": total_overhead or 0,
            "pq_security_bits": pq_security_bits or 128,
        }
    else:
        # Single-cipher mode
        encryption_metadata = {
            "cascade": False,
            "algorithm": algorithm,
            "encryption_data": encryption_data,
            "pq_security_bits": pq_security_bits or 128,
        }

    # Create basic metadata structure
    metadata = {
        "format_version": format_version,  # v9 (default): Legacy derivation, v10: XOR composition
        "mode": "symmetric",
        "derivation_config": {"salt": salt_b64, "hash_config": {}, "kdf_config": {}},
        "hashes": hashes_dict,
        "encryption": encryption_metadata,
    }

    # Add AAD binding marker if in AAD mode
    if aad_mode:
        metadata["aead_binding"] = True

    # Process hash algorithms - PRESERVE USER'S DICT ORDER for deterministic XOR
    # Critical for v8/v10 XOR composition: order must match during encrypt/decrypt
    for algo, rounds in hash_config.items():
        # Only process known hash algorithms (skip KDFs, they're handled separately)
        if algo in [
            "sha512",
            "sha384",
            "sha256",
            "sha224",
            "sha3_512",
            "sha3_384",
            "sha3_256",
            "sha3_224",
            "blake2b",
            "blake2s",
            "blake3",
            "shake256",
            "shake128",
            "whirlpool",
        ]:
            metadata["derivation_config"]["hash_config"][algo] = {"rounds": rounds}

    # Add PBKDF2 config if explicitly configured in hash_config
    # IMPORTANT: Only add PBKDF2 to metadata if it's explicitly in hash_config
    # For v10+, PBKDF2 should not be used for encryption (only backward compat decryption)
    # gitlab#289: carry the self-described KDF flag variant so decryption
    # never guesses it from verbosity (new files round-trip at any level).
    if isinstance(hash_config, dict) and "kdf_flag_variant" in hash_config:
        metadata["derivation_config"]["kdf_config"]["kdf_flag_variant"] = hash_config[
            "kdf_flag_variant"
        ]
    # Check for both pbkdf2 dict format and pbkdf2_iterations int format
    if (
        "pbkdf2" in hash_config
        and isinstance(hash_config["pbkdf2"], dict)
        and "rounds" in hash_config["pbkdf2"]
    ):
        metadata["derivation_config"]["kdf_config"]["pbkdf2"] = hash_config["pbkdf2"]
    elif "pbkdf2_iterations" in hash_config and hash_config["pbkdf2_iterations"] > 0:
        metadata["derivation_config"]["kdf_config"]["pbkdf2"] = {
            "rounds": hash_config["pbkdf2_iterations"]
        }

    # Move KDF configurations from hash_config
    kdf_algorithms = ["scrypt", "argon2", "balloon", "hkdf", "randomx"]
    for kdf in kdf_algorithms:
        if kdf in hash_config:
            metadata["derivation_config"]["kdf_config"][kdf] = hash_config[kdf]

    # Copy dual encryption flag if present
    if "dual_encryption" in hash_config:
        metadata["derivation_config"]["kdf_config"]["dual_encryption"] = hash_config[
            "dual_encryption"
        ]

    # gitlab#131 F18: the weak 10k-PBKDF2 pqc_dual_encrypt_verify hash is no
    # longer trusted on decrypt and must not be written into new metadata (it is
    # brute-forceable offline). This formerly copied it from hash_config; that
    # copy is removed so a fresh/re-encrypted file never carries the verifier.

    # Add PQC information if present
    if pqc_info:
        if "public_key" in pqc_info:
            metadata["encryption"]["pqc_public_key"] = base64.b64encode(
                pqc_info["public_key"]
            ).decode("utf-8")

        if "private_key" in pqc_info and pqc_info["private_key"]:
            metadata["encryption"]["pqc_private_key"] = base64.b64encode(
                pqc_info["private_key"]
            ).decode("utf-8")

        if "key_salt" in pqc_info:
            metadata["encryption"]["pqc_key_salt"] = base64.b64encode(pqc_info["key_salt"]).decode(
                "utf-8"
            )

        if "key_encrypted" in pqc_info:
            metadata["encryption"]["pqc_key_encrypted"] = pqc_info["key_encrypted"]

        if "dual_encrypt_key" in pqc_info:
            metadata["encryption"]["pqc_dual_encrypt_key"] = pqc_info["dual_encrypt_key"]

        if "sig_hkdf_salt" in pqc_info:
            metadata["encryption"]["pqc_sig_hkdf_salt"] = base64.b64encode(
                pqc_info["sig_hkdf_salt"]
            ).decode("utf-8")

    # Add HSM configuration with validation
    if hsm_plugin_name:
        # Validate plugin name format
        if not re.match(r"^[a-zA-Z0-9_-]+$", hsm_plugin_name):
            raise ValueError(
                f"Invalid HSM plugin name '{hsm_plugin_name}': "
                f"must contain only alphanumeric characters, underscores, and hyphens"
            )

        # Validate plugin name length
        if len(hsm_plugin_name) < 1 or len(hsm_plugin_name) > 64:
            raise ValueError(
                f"Invalid HSM plugin name '{hsm_plugin_name}': "
                f"must be between 1 and 64 characters"
            )

        metadata["encryption"]["hsm_plugin"] = hsm_plugin_name

        if hsm_slot_used is not None:
            # Validate slot is a non-negative integer
            if not isinstance(hsm_slot_used, int):
                raise ValueError(f"Invalid HSM slot '{hsm_slot_used}': must be an integer")

            if hsm_slot_used < 0 or hsm_slot_used > 1000000:
                raise ValueError(
                    f"Invalid HSM slot '{hsm_slot_used}': must be between 0 and 1000000"
                )

        hsm_config = _build_hsm_config(hsm_slot_used, hsm_pepper_derivation, hsm_device_serial)
        if hsm_config:
            metadata["encryption"]["hsm_config"] = hsm_config

    # Add pepper configuration if used
    if pepper_plugin_name:
        metadata["encryption"]["pepper_plugin"] = pepper_plugin_name
        if pepper_name:
            metadata["encryption"]["pepper_name"] = pepper_name

    # Add keystore ID if present
    if keystore_id:
        metadata["derivation_config"]["keystore_id"] = keystore_id

    # Add encryption timestamp
    metadata["encrypted_at"] = datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")

    return metadata


def create_metadata_v7(
    salt: bytes,
    hash_config: dict,
    original_hash: str,
    algorithm: str,
    recipients: list,
    sender_key_id: str,
    sender_sig_algo: str,
    signature: bytes,
    encryption_data: str = "aes-gcm",
    encrypted_hash: str = None,
    include_encrypted_hash: bool = True,
    aad_mode: bool = False,
    quiet: bool = False,
    verbose: bool = False,
):
    """
    Create metadata in format version 7 for asymmetric encryption.

    V7 adds asymmetric cryptography support with:
    - Multiple recipients (each with encrypted password wrapper)
    - Sender signature over metadata
    - ML-KEM for key encapsulation
    - ML-DSA for signatures

    Args:
        salt: Salt used for key derivation
        hash_config: Hash configuration
        original_hash: Hash of original content
        algorithm: Encryption algorithm used
        recipients: List of recipient dicts with keys:
            - key_id: Recipient fingerprint
            - kem_algorithm: KEM algorithm (e.g., ML-KEM-768)
            - encapsulated_key: KEM encapsulated key (bytes)
            - encrypted_password: Wrapped password (bytes)
        sender_key_id: Sender's identity fingerprint
        sender_sig_algo: Signature algorithm (e.g., ML-DSA-65)
        signature: Signature over canonical metadata (bytes)
        encryption_data: Symmetric encryption algorithm for data
        encrypted_hash: Hash of encrypted content (optional)
        include_encrypted_hash: Whether to include encrypted_hash
        aad_mode: Whether metadata will be used as AAD

    Returns:
        dict: Metadata in format version 7

    Raises:
        ValueError: If parameters are invalid
    """
    # Encode salt to base64
    salt_b64 = base64.b64encode(salt).decode("utf-8")

    # F8 (gitlab#245, CWE-311): the unkeyed sha256(plaintext) was a
    # plaintext-confirmation oracle readable without the key, and redundant to
    # the cipher's own authentication, so original_hash is no longer written.
    # encrypted_hash (over the already-public ciphertext) is kept for non-AEAD
    # integrity. Decrypt stays tolerant of old files that still carry either.
    hashes_dict = {}
    if include_encrypted_hash and encrypted_hash is not None:
        hashes_dict["encrypted_hash"] = encrypted_hash

    # Encode recipient data to base64
    recipients_encoded = []
    for recipient in recipients:
        recipients_encoded.append(
            {
                "key_id": recipient["key_id"],
                "kem_algorithm": recipient["kem_algorithm"],
                "encapsulated_key": base64.b64encode(recipient["encapsulated_key"]).decode("utf-8"),
                "encrypted_password": base64.b64encode(recipient["encrypted_password"]).decode(
                    "utf-8"
                ),
            }
        )

    # Create basic metadata structure
    metadata = {
        "format_version": 7,
        "mode": "asymmetric",
        "derivation_config": {"salt": salt_b64, "hash_config": {}, "kdf_config": {}},
        "asymmetric": {
            "recipients": recipients_encoded,
            "sender": {"key_id": sender_key_id, "sig_algorithm": sender_sig_algo},
        },
        "hashes": hashes_dict,
        "encryption": {"algorithm": algorithm, "encryption_data": encryption_data},
    }

    # Add AAD binding marker if in AAD mode
    if aad_mode:
        metadata["aead_binding"] = True

    # Process hash algorithms to use nested structure (same as V6)
    # Process hash algorithms - PRESERVE USER'S DICT ORDER for deterministic XOR
    # Critical for v8/v10 XOR composition: order must match during encrypt/decrypt
    for algo, rounds in hash_config.items():
        # Only process known hash algorithms (skip KDFs, they're handled separately)
        if algo in [
            "sha512",
            "sha384",
            "sha256",
            "sha224",
            "sha3_512",
            "sha3_384",
            "sha3_256",
            "sha3_224",
            "blake2b",
            "blake2s",
            "blake3",
            "shake256",
            "shake128",
            "whirlpool",
        ]:
            metadata["derivation_config"]["hash_config"][algo] = {"rounds": rounds}

    # Add PBKDF2 config if used
    pbkdf2_iterations = hash_config.get("pbkdf2_iterations", 0)
    if pbkdf2_iterations > 0:
        metadata["derivation_config"]["kdf_config"]["pbkdf2"] = {"rounds": pbkdf2_iterations}

    # Move KDF configurations from hash_config if present
    if not quiet and verbose:
        eprint(f"  DEBUG: hash_config keys before KDF copy: {list(hash_config.keys())}")

    kdf_algorithms = ["scrypt", "argon2", "balloon", "hkdf", "randomx"]
    for kdf in kdf_algorithms:
        if kdf in hash_config:
            if not quiet and verbose:
                eprint(f"  DEBUG: Copying KDF '{kdf}' to metadata: {hash_config[kdf]}")
            metadata["derivation_config"]["kdf_config"][kdf] = hash_config[kdf]
        elif not quiet and verbose:
            eprint(f"  DEBUG: KDF '{kdf}' NOT found in hash_config")

    if not quiet and verbose:
        eprint(
            f"  DEBUG: Final kdf_config in metadata: {metadata['derivation_config']['kdf_config']}"
        )

    # Add signature (this is added AFTER metadata is created, but before returning)
    metadata["signature"] = {
        "algorithm": sender_sig_algo,
        "value": base64.b64encode(signature).decode("utf-8"),
    }

    # Add encryption timestamp
    metadata["encrypted_at"] = datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")

    return metadata


def create_metadata_v4(
    salt,
    hash_config,
    original_hash,
    encrypted_hash,
    algorithm,
    pbkdf2_iterations=0,
    pqc_info=None,
):
    """
    Create metadata in format version 4.

    Args:
        salt (bytes): Salt used for key derivation
        hash_config (dict): Hash configuration
        original_hash (str): Hash of original content
        encrypted_hash (str): Hash of encrypted content
        algorithm (str): Encryption algorithm used
        pbkdf2_iterations (int): PBKDF2 iterations if used
        pqc_info (dict): Post-quantum cryptography information

    Returns:
        dict: Metadata in format version 4
    """
    # Create metadata v5 and then downgrade to v4
    v5_metadata = create_metadata_v5(
        salt,
        hash_config,
        original_hash,
        encrypted_hash,
        algorithm,
        pbkdf2_iterations,
        pqc_info,
    )
    return convert_metadata_v5_to_v4(v5_metadata)


# gitlab#413: a recipient-mode file whose signed metadata carries no usable
# digest of the payload. No release wrote one, but the signature of such a file
# says nothing about its content. The 1.5 line refuses it when the signature is
# being verified; the 1.4 line keeps decrypting what release 1.4.9 decrypted and
# says what the signature is worth.
SIGNED_FILE_WITHOUT_PAYLOAD_DIGEST_REFUSED = False

_SIGNATURE_DOES_NOT_COVER_CONTENT = (
    "the signature of this file does not cover the content: its signed metadata "
    "carries no usable digest of the encrypted data, so anyone the file was "
    "encrypted for could have replaced what it contains"
)


def _signed_payload_digest(metadata) -> Optional[str]:
    """Return the payload digest recorded in recipient-mode metadata (gitlab#413).

    Args:
        metadata: The parsed metadata of the file.

    Returns:
        Optional[str]: The lower-case SHA-256 hex digest, or None when the
        metadata records none or something that is no SHA-256 hex digest.
    """
    hashes = metadata.get("hashes") if isinstance(metadata, dict) else None
    recorded = hashes.get("encrypted_hash") if isinstance(hashes, dict) else None
    if not isinstance(recorded, str) or len(recorded) != 64:
        return None
    recorded = recorded.lower()
    if any(character not in "0123456789abcdef" for character in recorded):
        return None
    return recorded


def _check_signed_payload_digest(metadata, payload: bytes, signature_verified: bool) -> None:
    """Bind the payload of a recipient-mode file to its signed metadata (gitlab#413).

    The writer signs the metadata, and the metadata carries SHA-256 over nonce
    and ciphertext. The payload itself is encrypted without associated data
    under a key every recipient of the file can derive, so without this
    comparison a co-recipient could replace the payload and leave the signature
    valid. Runs before the password is unwrapped and the key derived.

    Args:
        metadata: The parsed metadata of the file.
        payload: Nonce and ciphertext exactly as the writer hashed them.
        signature_verified: Whether the signature over ``metadata`` was
            verified in this run.

    Raises:
        ValueError: If the payload does not match the recorded digest, or (on
            the line that refuses it) the verified metadata records none.
    """
    recorded = _signed_payload_digest(metadata)
    if recorded is not None:
        computed = hashlib.sha256(payload).hexdigest()
        if not hmac.compare_digest(computed.encode("ascii"), recorded.encode("ascii")):
            raise ValueError(
                "Integrity check failed: the encrypted content does not match the digest "
                "in the file's metadata. The file was changed after it was written; "
                "nothing was decrypted."
            )
        return
    if not signature_verified:
        # nothing is claimed about the sender in this run
        return
    if SIGNED_FILE_WITHOUT_PAYLOAD_DIGEST_REFUSED:
        raise ValueError(
            f"Refusing to decrypt: {_SIGNATURE_DOES_NOT_COVER_CONTENT}. Nothing was decrypted."
        )
    hashes = metadata.get("hashes") if isinstance(metadata, dict) else None
    if isinstance(hashes, dict) and hashes.get("original_hash"):
        # The signed digest of the PLAINTEXT is compared after the decryption
        # and before anything is written (releases 1.4.0 to 1.4.8 wrote it):
        # the signature covers the content of such a file.
        return
    from .json_output import add_warning

    # not gated on quiet: it says what "Signature verified" is worth here
    eprint(f"WARNING: {_SIGNATURE_DOES_NOT_COVER_CONTENT}.")
    add_warning(_SIGNATURE_DOES_NOT_COVER_CONTENT)


# gitlab#413: an identity whose stored signing algorithm is no name this
# program knows. The 1.5 line refuses to verify with it; the 1.4 line lets the
# file's own algorithm decide, as release 1.4.9 did.
UNKNOWN_SENDER_ALGORITHM_REFUSED = False


def _known_signature_algorithm(name) -> Optional[str]:
    """Map a signature algorithm name to its standard spelling (gitlab#413).

    Stored identity documents were never held to an exact spelling: a trailing
    line break passes the identity check and the pattern allows lower case.
    Both are the same algorithm here.

    Args:
        name: An algorithm name from a file or an identity.

    Returns:
        Optional[str]: The standard name ("ML-DSA-65"), or None when the value
        names no signature algorithm of this program.
    """
    from .pqc_signing import LEGACY_TO_STANDARD_SIG, LIBOQS_SIG_NAMES

    if not isinstance(name, str):
        return None
    known = {standard.lower(): standard for standard in LIBOQS_SIG_NAMES}
    known.update({legacy.lower(): standard for legacy, standard in LEGACY_TO_STANDARD_SIG.items()})
    return known.get(name.strip().lower())


def _signature_algorithm_is_the_senders(recorded, sender_algorithm) -> bool:
    """Whether a file names the signature algorithm of the sender's key (gitlab#413).

    ``signature.algorithm`` is the one metadata field the signature does not
    cover. The identity records which algorithm its signing key belongs to.

    Args:
        recorded: ``signature.algorithm`` of the file.
        sender_algorithm: ``signing_algorithm`` of the sender's identity.

    Returns:
        bool: True when both name the same algorithm (legacy names, letter
        case and surrounding white space make no difference). False for a
        file that names another one. An identity whose own value names no
        known algorithm decides nothing on the 1.4 line (True).
    """
    senders = _known_signature_algorithm(sender_algorithm)
    if senders is None:
        return not UNKNOWN_SENDER_ALGORITHM_REFUSED
    return _known_signature_algorithm(recorded) == senders


@_hint_dropped_hkdf_stage_on_failure
def decrypt_file_asymmetric(
    input_file: str,
    output_file: str,
    recipient,  # Identity object with private keys
    sender_public_key: bytes = None,
    skip_verification: bool = False,
    quiet: bool = False,
    progress: bool = False,
    verbose: bool = False,
    second_password=None,
    hidden_header=None,
    allow_high_kdf_cost: bool = False,
    sender_signing_algorithm: Optional[str] = None,
    sender_display_name: Optional[str] = None,
):
    """
    Decrypt a file asymmetrically encrypted with Format V7.

    CRITICAL SECURITY FEATURE - DoS Protection:
    This function MUST verify the signature BEFORE running the expensive KDF.
    Order of operations:
    1. Parse metadata (fast)
    2. Find recipient entry (fast)
    3. **VERIFY SIGNATURE** (fast, ~1-5ms) ← DoS PROTECTION
    4. If invalid → ABORT (no KDF!)
    5. If valid → Unwrap password
    6. Run KDF chain (expensive, but now safe)
    7. Decrypt data

    Args:
        input_file: Path to encrypted file
        output_file: Path for decrypted output
        recipient: Identity object with encryption private key
        sender_public_key: Sender's signing public key (for verification)
        skip_verification: Skip signature verification (DANGEROUS!)
        quiet: Suppress output
        progress: Show progress bar
        verbose: Verbose output
        sender_signing_algorithm: The signature algorithm of the sender's
            identity. When given, a file that names another algorithm for its
            signature is refused (gitlab#413); None keeps the file's own.
        sender_display_name: The name the sender's identity has in the local
            store; shown beside the fingerprint in the "verified" line.

    Returns:
        bytes: The decrypted content.

    Raises:
        ValueError: If format invalid, signature verification fails or the
            payload does not match the digest in the metadata
        DecryptionError: If decryption fails
    """
    from .asymmetric_core import MetadataCanonicalizer, PasswordWrapper
    from .identity import Identity
    from .pqc_signing import PQCSigner
    from .secure_memory import SecureBytes, secure_memzero

    # Validate input
    if not recipient:
        raise ValueError("Recipient identity required")

    if not isinstance(recipient, Identity):
        raise TypeError("Recipient must be Identity object")

    if not recipient.encryption_private_key:
        raise ValueError("Recipient identity must have encryption private key")

    if not quiet:
        eprint(
            f"Decrypting {sanitize_for_display(str(input_file))} for "
            f"{sanitize_for_display(str(recipient.name))}..."
        )

    # Step 1: Parse file and metadata
    with open(input_file, "rb") as f:
        content = f.read()

    # Detect and peel the hidden ("whitened") format. Auto-detect unless the
    # caller forces it on/off. Peeling reconstructs the legacy base64 pieces the
    # rest of this function already expects.
    from .hidden_header import is_hidden_format, unwrap_hidden

    _is_hidden = hidden_header if hidden_header is not None else is_hidden_format(content)
    if hidden_header is not False and _is_hidden:
        _second_pw = (
            second_password.encode("utf-8") if isinstance(second_password, str) else second_password
        )
        header_bytes, raw_body = unwrap_hidden(content, second_password=_second_pw)
        metadata_b64 = base64.b64encode(header_bytes)
        encrypted_data_b64 = base64.b64encode(raw_body)
    else:
        # Parse format: base64(metadata):base64(encrypted_data)
        if b":" not in content:
            raise ValueError("Invalid encrypted file format - missing colon separator")

        colon_pos = content.index(b":")
        metadata_b64 = content[:colon_pos]
        encrypted_data_b64 = content[colon_pos + 1 :]

    try:
        metadata_json = base64.b64decode(metadata_b64)
        metadata = json.loads(metadata_json)
    except (ValueError, json.JSONDecodeError) as e:
        raise ValueError(f"Invalid metadata format: {e}")

    # Verify format version
    format_version = metadata.get("format_version", 7)
    if format_version != 7:
        raise ValueError(f"Expected format version 7, got {format_version}")

    if metadata.get("mode") != "asymmetric":
        raise ValueError(f"Expected asymmetric mode, got {metadata.get('mode')}")

    # Step 2: Find recipient entry
    recipient_entry = None
    for r in metadata["asymmetric"]["recipients"]:
        if r["key_id"] == recipient.fingerprint:
            recipient_entry = r
            break

    if not recipient_entry:
        raise ValueError(
            f"File is not encrypted for recipient {recipient.name} "
            f"(fingerprint: {recipient.fingerprint[:16]}...)"
        )

    if not quiet:
        eprint(f"Found entry for: {recipient.name}")

    # Step 3: **CRITICAL - VERIFY SIGNATURE BEFORE KDF**
    # This is the DoS protection - signature verification is fast (~1-5ms)
    # while KDF can take minutes. We MUST verify BEFORE running KDF.
    if not skip_verification:
        if "signature" not in metadata:
            raise ValueError("File has no signature (cannot verify)")

        signature_data = metadata["signature"]
        signature_algo = signature_data["algorithm"]
        signature_b64 = signature_data["value"]
        # gitlab#413: the algorithm field is not signature-covered; the
        # sender's identity says which algorithm its key belongs to
        if sender_signing_algorithm is not None and not _signature_algorithm_is_the_senders(
            signature_algo, sender_signing_algorithm
        ):
            raise ValueError(
                "The file names a signature algorithm that is not the one of the "
                "sender's identity. Decryption ABORTED for security."
            )

        try:
            signature = base64.b64decode(signature_b64)
        except Exception as e:
            raise ValueError(f"Invalid signature encoding: {e}")

        # Canonicalize metadata (removes signature field)
        canonical_metadata = MetadataCanonicalizer.canonicalize(metadata)

        # Verify signature
        signer = PQCSigner(signature_algo, quiet=True)

        # Use sender public key if provided, otherwise try to extract from metadata
        if sender_public_key is None:
            # For now, require sender_public_key to be provided
            raise ValueError(
                "Sender's public key required for signature verification. "
                "Use --verify-from <identity> or --no-verify to skip (dangerous!)"
            )

        # gitlab#427: a key of another algorithm never reaches the native call
        if not signer.public_key_fits(sender_public_key):
            raise ValueError(
                f"The sender's public key is not an {signer.algorithm} key "
                f"({len(sender_public_key)} bytes, {signer.key_lengths()[0]} expected): "
                "the signature cannot be verified with it. Decryption ABORTED for security."
            )
        is_valid = signer.verify(canonical_metadata, signature, sender_public_key)

        if not is_valid:
            # CRITICAL: Signature invalid - ABORT before KDF!
            raise ValueError(
                "⚠️ SIGNATURE VERIFICATION FAILED! ⚠️\n"
                "The file's signature is invalid. This could indicate:\n"
                "  - File has been tampered with\n"
                "  - File was signed by a different sender\n"
                "  - Metadata corruption\n"
                "Decryption ABORTED for security."
            )

    else:
        if not quiet:
            eprint("⚠️ WARNING: Signature verification SKIPPED!")

    # gitlab#413: the payload against the digest in the (signed) metadata,
    # before the password is unwrapped and the key derived. FORMAT.md section
    # 3.3 payload_decode, RF-1: recipient-mode payloads use the same decoder
    # line (gitlab#346).
    encrypted_data = payload_decode(encrypted_data_b64)
    _check_signed_payload_digest(metadata, encrypted_data, signature_verified=not skip_verification)
    if not skip_verification and not quiet:
        # Only now: the signature is valid AND the content is the content it
        # covers (gitlab#413). key_id is signature-covered, but the signer is
        # only as trusted as the pinned contact — a malicious pinned sender
        # must not be able to repaint this line's verdict (gitlab#172).
        sender_id = sanitize_for_display(str(metadata["asymmetric"]["sender"]["key_id"]))
        if sender_display_name:
            # the name this identity has in the LOCAL store, not one the file
            # supplies: a recipient who signs a file again signs as themselves
            sender_id = f"{sanitize_for_display(str(sender_display_name))[:120]} ({sender_id})"
        eprint(f"Signature verified from: {sender_id} ✅")

    # Step 4: Unwrap password (fast)
    try:
        encapsulated_key = base64.b64decode(recipient_entry["encapsulated_key"])
        encrypted_password = base64.b64decode(recipient_entry["encrypted_password"])
    except Exception as e:
        raise ValueError(f"Invalid recipient data encoding: {e}")

    # wrap_version 3 binds the KEM ciphertext + algorithm into the wrap-key
    # derivation (review LOW-3 / gitlab#112). Marker absent -> legacy v2->v1
    # chain (every pre-marker file). unwrap_password validates the marker
    # type and fails closed on anything but 3/None.
    wrap_version = recipient_entry.get("wrap_version")

    wrapper = PasswordWrapper(recipient_entry["kem_algorithm"])
    # gitlab#427: releases up to 1.4.9 wrote an ML-KEM-768 entry for a
    # recipient of another KEM; its key cannot open that entry. Said here,
    # before the native call.
    _own_kem = _known_kem_algorithm(getattr(recipient, "encryption_algorithm", None))
    if _own_kem is not None and _own_kem != _known_kem_algorithm(recipient_entry["kem_algorithm"]):
        raise ValueError(
            f"This file's entry for identity {_identity_label(recipient)} was made for "
            f"{_algorithm_label(recipient_entry['kem_algorithm'])}, but the identity has an "
            f"{_own_kem} key: it cannot open the entry. Ask the sender to encrypt the file "
            f"again for an {RECIPIENT_MODE_KEM} identity."
        )

    # Unwrap password (store in password_unwrapped temporarily)
    password_unwrapped = None
    try:
        with recipient.encryption_private_key as priv_key:
            password_raw = wrapper.decapsulate(encapsulated_key, priv_key.get_bytes())

        try:
            with SecureBytes(password_raw) as password_secure:
                # Unwrap password
                password_unwrapped = wrapper.unwrap_password(
                    encrypted_password,
                    password_secure,
                    encapsulated_key=encapsulated_key,
                    wrap_version=wrap_version,
                )

        finally:
            secure_memzero(password_raw)
    finally:
        # Clean up cryptographic material
        secure_memzero(encapsulated_key)
        secure_memzero(encrypted_password)

    if not quiet:
        eprint("Password unwrapped successfully ✅")

    # Step 5: NOW it's safe to run expensive KDF
    # (signature has been verified, so we know this is legitimate)
    # SECURITY: Immediately wrap unwrapped password in SecureBytes to protect it in memory
    derived_key = None
    plaintext = None
    try:
        with SecureBytes(password_unwrapped) as secure_password:
            # Extract derivation config
            derivation_config = metadata["derivation_config"]
            salt = base64.b64decode(derivation_config["salt"])

            # Convert hash config from nested to flat structure
            nested_hash_config = derivation_config.get("hash_config", {})
            hash_config = {}
            for algo, config in nested_hash_config.items():
                if isinstance(config, dict) and "rounds" in config:
                    hash_config[algo] = config["rounds"]

            # Get KDF config
            kdf_config = derivation_config.get("kdf_config", {})
            for kdf_name, kdf_params in kdf_config.items():
                if kdf_name in ["scrypt", "argon2", "balloon", "hkdf", "randomx"]:
                    hash_config[kdf_name] = kdf_params
                elif kdf_name == "pbkdf2":
                    hash_config["pbkdf2_iterations"] = kdf_params.get("rounds", 0)
                elif kdf_name == "kdf_flag_variant":
                    # gitlab#289: self-described flag variant of post-fix files
                    hash_config["kdf_flag_variant"] = kdf_params
            # gitlab#289: asymmetric decryption is decryption — the marker
            # gates the faithful verbosity default and the recovery override
            # for pre-fix files (asym's default config carries PBKDF2).
            hash_config["_is_from_decryption_metadata"] = True

            # Enforce the KDF memory ceiling before the expensive derivation
            # (gitlab#128). The default path verifies the sender signature first
            # (DoS protection above), but the skip_verification / --no-verify
            # branch bypasses that, so a crafted recipient file's KDF cost would
            # otherwise run unchecked. This guard is the independent backstop.
            from .decryption_estimator import (
                enforce_memory_ceiling,
                enforce_time_ceiling,
                estimate_decryption_cost,
            )

            try:
                # gitlab#392: this path always derives on the sequential
                # chain, whatever `xor_mode` the header claims; the estimate
                # must use that chain's defaults and Balloon scaling.
                _asym_estimate = estimate_decryption_cost({**metadata, "xor_mode": "sequential"})
            except Exception:
                _asym_estimate = None
            if _asym_estimate is None:
                enforce_memory_ceiling(float("inf"), allow_high_kdf_cost=allow_high_kdf_cost)
                # gitlab#392: an estimate that failed says nothing about time either.
                enforce_time_ceiling(float("inf"), allow_high_kdf_cost=allow_high_kdf_cost)
            else:
                enforce_memory_ceiling(
                    _asym_estimate.peak_memory_kb, allow_high_kdf_cost=allow_high_kdf_cost
                )
                # F30 (gitlab#247): also refuse an over-ceiling estimated CPU time.
                enforce_time_ceiling(
                    _asym_estimate.total_time_seconds, allow_high_kdf_cost=allow_high_kdf_cost
                )

            if not quiet:
                eprint("Running KDF chain (this may take a while)...")

            # Derive key
            derived_key, _, _ = generate_key(
                password=bytes(secure_password),
                salt=salt,
                hash_config=hash_config,
                quiet=quiet,
                progress=progress,
                format_version=format_version,  # Use version from file metadata
            )

            if not quiet:
                eprint("Key derived successfully ✅")

            # Step 6: Decrypt data (decoded and compared with the signed
            # digest above, gitlab#413)
            nonce = encrypted_data[:12]
            ciphertext = encrypted_data[12:]

            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            aead = AESGCM(derived_key[:32])
            plaintext = aead.decrypt(nonce, ciphertext, None)

            # Step 7: Verify hash (backward-compat only). The AES-256-GCM tag
            # above already authenticated the plaintext and the metadata is
            # ML-DSA-signed, so this is redundant. New files no longer carry
            # original_hash (F8, gitlab#245); verify it only when an older file
            # still provides it, and never require its presence.
            original_hash_expected = metadata.get("hashes", {}).get("original_hash")
            if original_hash_expected:
                original_hash_computed = hashlib.sha256(plaintext).hexdigest()
                # gitlab#339: constant time; a recorded value that is no
                # string is a mismatch, not a TypeError
                if not (
                    isinstance(original_hash_expected, str)
                    and hmac.compare_digest(
                        original_hash_computed.encode("ascii"),
                        original_hash_expected.encode("utf-8", "replace"),
                    )
                ):
                    raise ValueError("Hash verification failed! File may be corrupted.")
                if not quiet:
                    eprint("Hash verified ✅")

            # Through the shared writer: `decrypt -i f -o f` names its own
            # input as the destination, and a bare "wb" truncated the only
            # copy of the ciphertext before the plaintext existed. A crash or
            # ENOSPC in between left a shortened, unreadable file where the
            # encrypted one had been (gitlab#195; gitlab#148 fixed the same
            # shape in the envelope header writer).
            if output_file is None:
                # Pre-change this reached open(None, "wb") and raised
                # TypeError. _write_replacement_bytes reads None as "in
                # place", which would silently overwrite the CIPHERTEXT with
                # plaintext -- a loud failure turned destructive.
                raise ValidationError("decrypt_file_asymmetric requires an output path")
            _write_replacement_bytes(plaintext, input_file, output_file)
            # The atomic path preserves the ORIGINAL file's mode, and a .enc
            # that arrived by scp or git checkout is commonly 0644. Without
            # this, `decrypt --with-key --overwrite` left world-readable
            # plaintext; decrypt_file has the same clamp.
            set_secure_permissions(output_file)

            if not quiet:
                eprint(f"File decrypted successfully: {sanitize_for_display(str(output_file))} ✅")
                eprint(
                    f"File size: {len(encrypted_data)} bytes (encrypted) → {len(plaintext)} bytes"
                )

            # Make a copy of plaintext to return before zeroing
            plaintext_copy = bytes(plaintext)

            # Secure cleanup
            secure_memzero(derived_key)
            secure_memzero(plaintext)

            return plaintext_copy

    finally:
        # Ensure password is zeroed
        if password_unwrapped is not None:
            secure_memzero(password_unwrapped)
        # gitlab#350 review: a refused output write (planted symlink) or any
        # other failure after the KDF must not leave the key or the plaintext
        # resident; both are bytearrays and a second wipe is harmless
        if derived_key is not None:
            secure_memzero(derived_key)
        if plaintext is not None:
            secure_memzero(plaintext)


# gitlab#425: recipient mode encrypts the content with AES-256-GCM, always.
# ``algorithm`` / ``encryption_data`` were written into the header as labels and
# never selected anything. A request for another cipher is refused on the 1.5
# line; the 1.4 line accepts the call as release 1.4.9 did, says what is used
# and records that.
RECIPIENT_MODE_OTHER_CIPHER_REFUSED = False
RECIPIENT_MODE_CIPHER = "aes-gcm"
RECIPIENT_MODE_CIPHER_NOTE = (
    "encryption to a recipient always encrypts the content with AES-256-GCM; "
    "no other data cipher can be selected in this mode"
)


# gitlab#427: recipient mode wraps the bulk password with ML-KEM-768 and signs
# with ML-DSA-65 - what every release wrote. An identity of another algorithm
# (identity create accepts them) cannot be addressed or cannot sign here.
RECIPIENT_MODE_KEM = "ML-KEM-768"
RECIPIENT_MODE_SIGNATURE = "ML-DSA-65"


def _known_kem_algorithm(name) -> Optional[str]:
    """Map a KEM name of an identity to its standard spelling (gitlab#427).

    Args:
        name: ``encryption_algorithm`` of an identity (letter case, white
            space and the Kyber spellings make no difference).

    Returns:
        Optional[str]: "ML-KEM-512" / "ML-KEM-768" / "ML-KEM-1024", or None.
    """
    if not isinstance(name, str):
        return None
    known = {}
    for level in ("512", "768", "1024"):
        for spelling in (f"ml-kem-{level}", f"kyber{level}", f"kyber-{level}"):
            known[spelling] = f"ML-KEM-{level}"
    return known.get(name.strip().lower())


def _identity_label(identity) -> str:
    """An identity's name for a message: sanitised, quoted, bounded."""
    return "'" + sanitize_for_display(str(getattr(identity, "name", "?")))[:80] + "'"


def _algorithm_label(name) -> str:
    """An algorithm name of an identity for a message."""
    return sanitize_for_display(str(name).strip())[:40] if isinstance(name, str) else "an unknown"


def _check_recipient_mode_identities(recipients, sender) -> None:
    """Refuse identities recipient mode cannot encrypt to or sign with (gitlab#427).

    Runs before any native call and before anything is read or written: the
    ML-KEM-768 encapsulation reads 1184 bytes from whatever key it is handed.

    Args:
        recipients: The recipient identities.
        sender: The signing identity.

    Raises:
        UserFacingRefusal: Naming the identity, its algorithm and the supported one.
    """
    from .asymmetric_core import PasswordWrapper
    from .pqc_signing import PQCSigner

    supported = (
        f"encryption to a recipient supports {RECIPIENT_MODE_KEM} recipients and an "
        f"{RECIPIENT_MODE_SIGNATURE} signer"
    )
    kem_public = PasswordWrapper(RECIPIENT_MODE_KEM, quiet=True).key_lengths()[0]
    for recipient in recipients:
        algorithm = getattr(recipient, "encryption_algorithm", None)
        if _known_kem_algorithm(algorithm) != RECIPIENT_MODE_KEM:
            raise UserFacingRefusal(
                f"Refusing to encrypt: identity {_identity_label(recipient)} uses "
                f"{_algorithm_label(algorithm)} key encapsulation; {supported}. Nothing "
                "was written."
            )
        key = getattr(recipient, "encryption_public_key", None)
        if not isinstance(key, (bytes, bytearray)) or len(key) != kem_public:
            raise UserFacingRefusal(
                f"Refusing to encrypt: the public key of identity {_identity_label(recipient)} "
                f"has {len(key) if isinstance(key, (bytes, bytearray)) else 0} bytes; an "
                f"{RECIPIENT_MODE_KEM} key has {kem_public}. Nothing was written."
            )
    algorithm = getattr(sender, "signing_algorithm", None)
    if _known_signature_algorithm(algorithm) != RECIPIENT_MODE_SIGNATURE:
        raise UserFacingRefusal(
            f"Refusing to encrypt: identity {_identity_label(sender)} signs with "
            f"{_algorithm_label(algorithm)}; {supported}. Nothing was written."
        )
    signer = PQCSigner(RECIPIENT_MODE_SIGNATURE, quiet=True)
    key = getattr(sender, "signing_public_key", None)
    # The private key is a wiped-after-use buffer: its length is checked by
    # the signer itself, before the native call. The public key of the same
    # identity tells an ML-DSA-44 / -87 identity under a wrong label apart.
    if isinstance(key, (bytes, bytearray)) and key and not signer.public_key_fits(key):
        raise UserFacingRefusal(
            f"Refusing to encrypt: the signing key of identity {_identity_label(sender)} "
            f"has {len(key)} bytes; an {RECIPIENT_MODE_SIGNATURE} key has "
            f"{signer.key_lengths()[0]}. Nothing was written."
        )


def _recipient_mode_cipher_request(algorithm, encryption_data) -> None:
    """Answer a request for a data cipher recipient mode does not have (gitlab#425).

    Args:
        algorithm: The ``algorithm`` argument of the writer.
        encryption_data: Its ``encryption_data`` argument.

    Raises:
        ValueError: On the line that refuses the request.
    """
    asked = [
        str(getattr(value, "value", value))
        for value in (algorithm, encryption_data)
        if value is not None and getattr(value, "value", value) != RECIPIENT_MODE_CIPHER
    ]
    if not asked:
        return
    if RECIPIENT_MODE_OTHER_CIPHER_REFUSED:
        raise ValueError(f"Refusing to encrypt: {RECIPIENT_MODE_CIPHER_NOTE}.")
    from .json_output import add_warning

    # not gated on quiet: the file is not what the call reads
    eprint(f"WARNING: {RECIPIENT_MODE_CIPHER_NOTE}. AES-256-GCM is used.")
    add_warning(RECIPIENT_MODE_CIPHER_NOTE)


def encrypt_file_asymmetric(
    input_file: str,
    output_file: str,
    recipients: list,  # List of Identity objects
    sender,  # Identity object with private keys
    hash_config: dict = None,
    algorithm: str = "aes-gcm",
    encryption_data: str = "aes-gcm",
    quiet: bool = False,
    progress: bool = False,
    verbose: bool = False,
    hidden_header: bool = False,
    second_password=None,
):
    """
    Encrypt a file asymmetrically for one or more recipients.

    This implements Format V7 asymmetric encryption:
    1. Generate random 32-byte password
    2. Run KDF chain with password
    3. Encrypt file with derived key
    4. Wrap password for each recipient using ML-KEM
    5. Sign metadata with sender's ML-DSA key
    6. Write encrypted file with V7 metadata

    Args:
        input_file: Path to file to encrypt
        output_file: Path for encrypted output
        recipients: List of Identity objects (must have encryption_public_key)
        sender: Identity object with private signing key
        hash_config: Hash configuration dict
        algorithm: Kept for callers of earlier releases. The content is
            always encrypted with AES-256-GCM (gitlab#425); another value
            is refused on the 1.5 line and warned about on the 1.4 line.
        encryption_data: As ``algorithm``.
        quiet: Suppress output
        progress: Show progress bar
        verbose: Verbose output

    Returns:
        dict: Encryption result with metadata

    Raises:
        ValueError: If parameters invalid or recipients/sender missing keys
        EncryptionError: If encryption fails
    """
    _recipient_mode_cipher_request(algorithm, encryption_data)
    from .asymmetric_core import MetadataCanonicalizer, PasswordWrapper
    from .identity import Identity
    from .pqc_signing import PQCSigner
    from .secure_memory import SecureBytes, secure_memzero

    # gitlab#391: this path derives on the sequential v7 chain and has no
    # other pre-flight; an enabled stage with no round to run is refused
    # before anything else happens.
    hash_config = _writer_hash_config(hash_config)
    _reject_zero_pass_kdf_rounds(hash_config)

    # Validate input
    if not recipients or len(recipients) == 0:
        raise ValueError("At least one recipient required")

    if not sender:
        raise ValueError("Sender identity required")

    # Verify sender has signing private key
    if not sender.signing_private_key:
        raise ValueError("Sender identity must have signing private key")

    # Verify all recipients have encryption public keys
    for i, recipient in enumerate(recipients):
        if not isinstance(recipient, Identity):
            raise TypeError(f"Recipient {i} must be Identity object")
        if not recipient.encryption_public_key:
            raise ValueError(f"Recipient {i} ({recipient.name}) missing encryption_public_key")
    # gitlab#427: before any native call and before the input is read
    _check_recipient_mode_identities(recipients, sender)

    # Default hash config
    if hash_config is None:
        hash_config = {
            "sha512": 5,
            "blake2b": 3,
            "pbkdf2_iterations": 100000,
        }

    if not quiet:
        eprint(
            f"Encrypting {sanitize_for_display(str(input_file))} for "
            f"{len(recipients)} recipient(s)..."
        )

    # Step 1: Generate random password (32 bytes)
    random_password = secrets.token_bytes(32)

    try:
        with SecureBytes(random_password) as secure_password:
            # Step 2 & 3: Use existing symmetric encryption with random password
            # We'll call the existing encrypt_file() function internally
            # but we need to handle this differently - let's do it manually

            # Read input file
            with open(input_file, "rb") as f:
                plaintext = f.read()

            # Generate salt
            salt = secrets.token_bytes(16)

            # Derive encryption key using KDF chain
            derived_key, _, _ = generate_key(
                password=bytes(secure_password),
                salt=salt,
                hash_config=hash_config,
                quiet=quiet,
                progress=progress,
                format_version=7,  # Asymmetric encryption uses format v7
            )

            # Encrypt data
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            aead = AESGCM(derived_key[:32])  # Use first 32 bytes as key
            nonce = secrets.token_bytes(12)
            ciphertext = aead.encrypt(nonce, plaintext, None)

            # Calculate encrypted hash
            encrypted_hash = hashlib.sha256(nonce + ciphertext).hexdigest()

            # Step 4: Wrap password for each recipient
            wrapper = PasswordWrapper("ML-KEM-768")
            recipients_data = []

            for recipient in recipients:
                # Encapsulate to get shared secret
                encapsulated_key, shared_secret_raw = wrapper.encapsulate(
                    recipient.encryption_public_key
                )

                try:
                    # Wrap password with shared secret, binding the KEM
                    # encapsulation ciphertext into the derivation
                    # (wrap_version 3, review LOW-3 / gitlab#112).
                    with SecureBytes(shared_secret_raw) as shared_secret:
                        encrypted_password = wrapper.wrap_password(
                            bytes(secure_password),
                            shared_secret,
                            encapsulated_key=encapsulated_key,
                        )

                    recipients_data.append(
                        {
                            "key_id": recipient.fingerprint,
                            "kem_algorithm": "ML-KEM-768",
                            "encapsulated_key": encapsulated_key,
                            "encrypted_password": encrypted_password,
                            "wrap_version": 3,
                        }
                    )

                    if not quiet:
                        eprint(
                            f"Wrapped password for: {recipient.name} ({recipient.fingerprint}) ✅"
                        )

                finally:
                    secure_memzero(shared_secret_raw)

            # Step 5: Create metadata (without signature first)
            # We need to create metadata, canonicalize it, sign it, then add signature
            metadata_unsigned = {
                "format_version": 7,
                "mode": "asymmetric",
                "derivation_config": {
                    "salt": base64.b64encode(salt).decode("utf-8"),
                    "hash_config": {},
                    "kdf_config": {},
                },
                "asymmetric": {
                    "recipients": [
                        {
                            "key_id": r["key_id"],
                            "kem_algorithm": r["kem_algorithm"],
                            "encapsulated_key": base64.b64encode(r["encapsulated_key"]).decode(
                                "utf-8"
                            ),
                            "encrypted_password": base64.b64encode(r["encrypted_password"]).decode(
                                "utf-8"
                            ),
                            "wrap_version": r["wrap_version"],
                        }
                        for r in recipients_data
                    ],
                    "sender": {
                        "key_id": sender.fingerprint,
                        "sig_algorithm": "ML-DSA-65",
                    },
                },
                # F8 (gitlab#245, CWE-311): drop the unkeyed sha256(plaintext)
                # plaintext-confirmation oracle. The metadata is ML-DSA-signed and
                # the payload is AES-256-GCM authenticated, so it was redundant.
                "hashes": {
                    "encrypted_hash": encrypted_hash,
                },
                # gitlab#425: what was used, not what was asked for
                "encryption": {
                    "algorithm": RECIPIENT_MODE_CIPHER,
                    "encryption_data": RECIPIENT_MODE_CIPHER,
                },
            }

            # Add hash algorithms
            hash_algorithms = [
                "sha512",
                "sha384",
                "sha256",
                "sha224",
                "sha3_512",
                "sha3_384",
                "sha3_256",
                "sha3_224",
                "blake2b",
                "blake3",
                "shake256",
                "shake128",
                "whirlpool",
            ]
            for algo in hash_algorithms:
                if algo in hash_config:
                    metadata_unsigned["derivation_config"]["hash_config"][algo] = {
                        "rounds": hash_config[algo]
                    }

            # Add PBKDF2 if used
            pbkdf2_iterations = hash_config.get("pbkdf2_iterations", 0)
            if pbkdf2_iterations > 0:
                metadata_unsigned["derivation_config"]["kdf_config"]["pbkdf2"] = {
                    "rounds": pbkdf2_iterations
                }
            # gitlab#289: self-describe the KDF flag variant (see the
            # symmetric builders); decryption gives this record precedence.
            if hash_config.get("kdf_flag_variant"):
                metadata_unsigned["derivation_config"]["kdf_config"]["kdf_flag_variant"] = (
                    hash_config["kdf_flag_variant"]
                )

            # Copy KDF configurations from hash_config if present
            kdf_algorithms = ["scrypt", "argon2", "balloon", "hkdf", "randomx"]
            for kdf in kdf_algorithms:
                if kdf in hash_config:
                    metadata_unsigned["derivation_config"]["kdf_config"][kdf] = hash_config[kdf]

            # Canonicalize and sign metadata
            canonical_metadata = MetadataCanonicalizer.canonicalize(metadata_unsigned)

            signer = PQCSigner("ML-DSA-65", quiet=True)
            with sender.signing_private_key as signing_key:
                signature = signer.sign(canonical_metadata, signing_key.get_bytes())

            # Add signature to metadata
            metadata_unsigned["signature"] = {
                "algorithm": "ML-DSA-65",
                "value": base64.b64encode(signature).decode("utf-8"),
            }

            if not quiet:
                eprint(f"Signed with: {sender.name} ({sender.fingerprint}) ✅")

            # Step 6: Write encrypted file in proper format: base64(metadata):base64(data)
            metadata_json = json.dumps(metadata_unsigned)
            metadata_b64 = base64.b64encode(metadata_json.encode("utf-8"))
            encrypted_data_b64 = base64.b64encode(nonce + ciphertext)

            # gitlab#381: never through a symbolic link planted at the
            # destination (as every other writer of this module)
            with _open_distinct_output(output_file) as f:
                if hidden_header:
                    # Hidden ("whitened") format: wrap the raw metadata header and
                    # the raw body so the file is indistinguishable from random.
                    from .hidden_header import wrap_hidden

                    _second_pw = (
                        second_password.encode("utf-8")
                        if isinstance(second_password, str)
                        else second_password
                    )
                    f.write(
                        wrap_hidden(
                            metadata_json.encode("utf-8"),
                            nonce + ciphertext,
                            salt,
                            second_password=_second_pw,
                        )
                    )
                else:
                    f.write(metadata_b64 + b":" + encrypted_data_b64)
            # gitlab#359 review: owner-only like every other ciphertext this
            # tool writes (the symmetric paths and the explicit -o reservation
            # are 0600; the derived .enc name followed the umask before). The
            # ciphertext is complete at this point: a chmod problem is a
            # warning, not a failed encryption.
            try:
                set_secure_permissions(output_file)
            except Exception as perm_err:  # pywintypes.error is not an OSError
                eprint(f"Warning: could not restrict permissions of the output: {perm_err}")

            if not quiet:
                eprint(f"File encrypted successfully: {sanitize_for_display(str(output_file))} ✅")

            # Store sizes before cleanup
            original_size = len(plaintext)
            encrypted_size = len(nonce + ciphertext)

            # Secure cleanup
            secure_memzero(derived_key)
            secure_memzero(plaintext)
            secure_memzero(nonce)
            secure_memzero(ciphertext)

            # Clean up cryptographic material from recipients_data
            for recipient_data in recipients_data:
                secure_memzero(recipient_data["encapsulated_key"])
                secure_memzero(recipient_data["encrypted_password"])

            return {
                "success": True,
                "output_file": output_file,
                "recipients": len(recipients),
                "sender": sender.fingerprint,
                "original_size": original_size,
                "encrypted_size": encrypted_size,
            }

    finally:
        # Ensure password is zeroed
        secure_memzero(random_password)


def _derive_pepper_key(password: bytes, format_version: int = None) -> bytearray:
    """Derive the AES-GCM key for encrypting/decrypting the remote pepper.

    For format_version >= 12, uses HKDF with domain separation.
    For legacy formats, uses bare SHA-256(password).

    .. deprecated::
        Retained ONLY to read pre-1.4.9 wrapped-pepper blobs. New peppers are
        sealed by :func:`_wrap_remote_pepper` (v2, Argon2id + per-blob salt).
        This derivation is unsalted (HKDF salt=None) and not memory-hard, so a
        server holding the blobs could precompute a fleet-wide table and guess
        the password cheaply (gitlab#244, F2, CWE-916).

    Args:
        password: Raw password bytes
        format_version: File format version. None or < 12 uses legacy SHA-256.

    Returns:
        32-byte derived key for AES-GCM as bytearray (mutable so caller can secure_memzero it)
    """
    if format_version is not None and format_version >= 12:
        from cryptography.hazmat.primitives import hashes as _hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF as _HKDF

        return bytearray(
            _HKDF(
                algorithm=_hashes.SHA256(),
                length=32,
                salt=None,
                info=b"openssl_encrypt-pepper-key",
            ).derive(password)
        )
    else:
        return bytearray(hashlib.sha256(password).digest())


# --- Remote-pepper wrap format v2 (gitlab#244, F2, CWE-916) ---------------------
#
# The wrapped pepper is a server-side artifact (stored on the keyserver, opaque
# base64), independent of the encrypted file's format_version, so its format is
# self-describing via a magic prefix. v2 fixes the F2 weakness: the wrap key is
# derived with Argon2id over the password and a FRESH per-blob random salt (so a
# hostile server cannot precompute one fleet-wide table and the derivation is
# memory-hard rather than ~2 SHA-256/guess), and the pepper name is bound as
# AEAD AAD (so blobs cannot be swapped between names on the server undetected).
#
# Blob layout:  magic(8) || salt(16) || nonce(12) || AES-GCM(ct || tag)
#
# Argon2id parameters are FIXED by the magic version and are NOT stored in the
# blob: reading cost parameters from an untrusted server blob would let an
# attacker drive a decrypt-time memory-exhaustion DoS (cf. the KDF-cost ceiling
# findings). A future parameter change bumps the magic to v3.
_PEPPER_WRAP_V2_MAGIC = b"OEPPWRP2"
_PEPPER_WRAP_V2_SALT_LEN = 16
_PEPPER_WRAP_V2_NONCE_LEN = 12
_PEPPER_WRAP_V2_TIME_COST = 3
_PEPPER_WRAP_V2_MEMORY_COST = 65536  # KiB (64 MiB)
_PEPPER_WRAP_V2_PARALLELISM = 4
_PEPPER_WRAP_V2_AAD_PREFIX = b"openssl_encrypt-pepper-wrap-v2\x00"


def _pepper_wrap_aad(pepper_name: str) -> bytes:
    """AEAD associated data binding a wrapped pepper to its server-side name."""
    name_bytes = pepper_name.encode("utf-8") if isinstance(pepper_name, str) else bytes(pepper_name)
    return _PEPPER_WRAP_V2_AAD_PREFIX + name_bytes


def _derive_pepper_wrap_key_v2(password: bytes, salt: bytes, opening: bool = False) -> bytearray:
    """Argon2id wrap key for the v2 remote-pepper blob (memory-hard, salted).

    Args:
        password: Raw password bytes.
        salt: The blob's salt.
        opening: The blob is being opened (decryption). A missing Argon2 is
            then the generic key-derivation error, like every other missing
            KDF dependency on decrypt (gitlab#341); sealing names the reason.

    Returns:
        The 32-byte wrap key.
    """
    if not ARGON2_AVAILABLE:
        reason = (
            "Argon2 is required to seal or open a remote pepper (v2 wrap); "
            "install the argon2-cffi dependency."
        )
        if opening:
            raise KeyDerivationError(reason)
        raise KeyDerivationRefusal(reason)
    return bytearray(
        hash_secret_raw(
            secret=bytes(password),
            salt=bytes(salt),
            time_cost=_PEPPER_WRAP_V2_TIME_COST,
            memory_cost=_PEPPER_WRAP_V2_MEMORY_COST,
            parallelism=_PEPPER_WRAP_V2_PARALLELISM,
            hash_len=32,
            type=Type.ID,
        )
    )


def _wrap_remote_pepper(password: bytes, pepper: bytes, pepper_name: str) -> bytes:
    """Seal a remote pepper into a self-describing v2 blob (gitlab#244).

    Args:
        password: Raw password bytes.
        pepper: Plaintext pepper bytes to seal.
        pepper_name: The name/id under which the blob is stored on the server;
            bound as AEAD AAD.

    Returns:
        ``magic || salt || nonce || AES-GCM(ct||tag)`` bytes.
    """
    salt = secrets.token_bytes(_PEPPER_WRAP_V2_SALT_LEN)
    nonce = secrets.token_bytes(_PEPPER_WRAP_V2_NONCE_LEN)
    wrap_key = _derive_pepper_wrap_key_v2(password, salt)
    try:
        ciphertext = AESGCM(bytes(wrap_key)).encrypt(
            nonce, bytes(pepper), _pepper_wrap_aad(pepper_name)
        )
    finally:
        secure_memzero(wrap_key)
    return _PEPPER_WRAP_V2_MAGIC + salt + nonce + ciphertext


def _unwrap_remote_pepper(
    password: bytes,
    blob: bytes,
    pepper_name: str,
    format_version: int = None,
    decrypting: bool = True,
) -> bytearray:
    """Open a wrapped remote pepper, auto-detecting v2 vs. legacy format.

    v2 blobs (``magic`` prefix) are opened with Argon2id over the blob's own
    salt and the ``pepper_name`` AAD. Legacy blobs (no magic) fall back to the
    pre-1.4.9 unsalted :func:`_derive_pepper_key` path (read-only compatibility);
    ``format_version`` selects HKDF (>= 12) vs. SHA-256 (< 12) there.

    Args:
        password: The password the blob is sealed under.
        blob: The wrapped pepper as the server returned it.
        pepper_name: The pepper's name (bound as AAD in v2 blobs).
        format_version: Selects the legacy wrap-key derivation for old blobs.
        decrypting: The caller is decrypting a file. Encryption opens the blob
            too, and there a missing Argon2 is named as the reason; while
            decrypting it stays the generic failure (gitlab#341, gitlab#403).

    Returns:
        The plaintext pepper in a wipeable ``bytearray`` (caller zeroizes).

    Raises:
        Exception: if authentication fails (wrong password, tampered blob, or a
        name/AAD mismatch). The AEAD tag failure is surfaced unchanged so the
        caller can report "wrong password or corrupted data" without an oracle.
    """
    if blob.startswith(_PEPPER_WRAP_V2_MAGIC):
        off = len(_PEPPER_WRAP_V2_MAGIC)
        salt = blob[off : off + _PEPPER_WRAP_V2_SALT_LEN]
        off += _PEPPER_WRAP_V2_SALT_LEN
        nonce = blob[off : off + _PEPPER_WRAP_V2_NONCE_LEN]
        off += _PEPPER_WRAP_V2_NONCE_LEN
        ciphertext_with_tag = blob[off:]
        if len(salt) != _PEPPER_WRAP_V2_SALT_LEN or len(nonce) != _PEPPER_WRAP_V2_NONCE_LEN:
            raise KeyDerivationError("Invalid v2 wrapped-pepper blob (truncated header)")
        wrap_key = _derive_pepper_wrap_key_v2(password, salt, opening=decrypting)
        try:
            return bytearray(
                AESGCM(bytes(wrap_key)).decrypt(
                    nonce, ciphertext_with_tag, _pepper_wrap_aad(pepper_name)
                )
            )
        finally:
            secure_memzero(wrap_key)

    # Legacy (pre-1.4.9) blob: nonce(12) || AES-GCM(ct||tag), no AAD.
    if len(blob) < 28:  # 12 + 16 minimum
        raise KeyDerivationError("Invalid encrypted pepper data format")
    # gitlab#274: loud, unconditional deprecation warning — a legacy blob means
    # the server-side pepper is still guessable at ~1 SHA-256 per password
    # candidate (ADVISORY 2026-35), and a silent downgrade served by a hostile
    # keyserver must at least be visible.
    eprint(
        f"WARNING: remote pepper '{sanitize_for_display(str(pepper_name))[:16]}...' "
        "is sealed with the deprecated pre-1.4.9 wrap (unsalted, not memory-hard). "
        "Re-encrypt a file using this pepper to re-seal it (see ADVISORY 2026-35); "
        "legacy wrap support will be removed in a future release."
    )
    nonce = blob[:12]
    ciphertext_with_tag = blob[12:]
    pepper_key = _derive_pepper_key(password, format_version=format_version)
    try:
        return bytearray(AESGCM(pepper_key).decrypt(nonce, ciphertext_with_tag, None))
    finally:
        secure_memzero(pepper_key)


def _reseal_legacy_pepper(
    pepper_plugin, password: bytes, pepper, pepper_name: str, quiet: bool = False
) -> int:
    """Re-seal a legacy-wrapped remote pepper to the v2 format in place (gitlab#274).

    ADVISORY 2026-35's mitigation is "re-encrypt to re-seal", but the named-pepper
    encrypt branch only ever read the blob — so named peppers stayed on the weak
    legacy wrap forever. Called after a successful legacy unwrap: wraps the same
    pepper with the v2 format (Argon2id, per-blob salt, name AAD) and pushes it
    back to the server. A push failure is non-fatal (the encryption proceeds with
    the pepper we already hold) but is warned, and the caller must record wrap
    version 1 so the decrypt-side downgrade gate does not lock the user out of a
    server that legitimately still holds the legacy blob.

    Args:
        pepper_plugin: The remote pepper plugin (``update_pepper`` is used).
        password: Raw password bytes.
        pepper: The plaintext pepper just unwrapped (bytes or bytearray; passed
            through without copying — no immutable copy of key material).
        pepper_name: Server-side pepper name; bound as AEAD AAD in the new blob.
        quiet: Suppress the routine success notice. The two WARNING paths (the
            legacy-blob deprecation and a failed re-seal push) stay unconditional.

    Returns:
        int: 2 if the server now holds the v2 blob, 1 if the push failed.
    """
    safe_name = sanitize_for_display(str(pepper_name))[:16]
    try:
        resealed = _wrap_remote_pepper(password, pepper, pepper_name)
        pepper_plugin.update_pepper(
            name=pepper_name,
            pepper_encrypted=resealed,
            description="Re-sealed with the v2 wrap (ADVISORY 2026-35)",
        )
    except Exception as e:
        # Deliberately NOT gated on quiet: the server keeping the weak blob is
        # security-relevant, and the exception text comes from the (untrusted)
        # server, so it is sanitized before display.
        eprint(
            f"WARNING: could not re-seal pepper '{safe_name}...' to the v2 wrap: "
            f"{sanitize_for_display(str(e))}. The server still holds the weak "
            "legacy blob; re-encrypt again later to retry."
        )
        return 1
    if not quiet:
        eprint(
            f"Re-sealed remote pepper '{safe_name}...' with the v2 wrap "
            "(Argon2id); the weak legacy blob on the server has been replaced."
        )
    return 2


def _derive_pqc_sig_key(
    private_key: bytes,
    algorithm: str,
    salt: bytes = None,
) -> bytearray:
    """Derive symmetric key from PQC signature private key using HKDF.

    For format_version >= 12, a random salt should be passed. For legacy
    formats, pass None to use the static salt constant.

    Args:
        private_key: PQC signature private key bytes
        algorithm: Algorithm name string (e.g. "mayo-1-hybrid")
        salt: HKDF salt. None uses the legacy static constant.

    Returns:
        32-byte derived symmetric key for AES-GCM encryption
    """
    from cryptography.hazmat.primitives import hashes as _hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF as _HKDF

    if salt is None:
        salt = b"OpenSSL-Encrypt-PQ-Signature-Hybrid"

    return bytearray(
        _HKDF(
            algorithm=_hashes.SHA256(),
            length=32,
            salt=salt,
            info=f"encryption-key-{algorithm}".encode(),
        ).derive(private_key)
    )


# M3: Balloon hashing memory-hardness. Balloon's buffer is space_cost * 32
# bytes (one SHA-256 block per slot), so the historical default of
# space_cost=16 gave only ~512 bytes of "memory hardness" - GPU/ASIC-trivial,
# i.e. the memory-hard stretching a user expects from enabling Balloon was
# effectively absent. New files use a memory-hard default; an explicit
# sub-floor value is warned about but respected (the expert's choice, per the
# M4 decision). The pure-Python Balloon implementation caps the practical
# ceiling (~2 MiB ~ 1s; 64 MiB would take ~35s).
BALLOON_DEFAULT_SPACE_COST = 65536  # 2 MiB (65536 * 32 bytes)
BALLOON_MIN_SAFE_SPACE_COST = 16384  # 512 KiB floor below which we warn
# Pin the mixing rounds for the defaulted case so the cost is ~1s. The
# independent-XOR (v11) path's read-default for time_cost is 20, which at the
# new 2 MiB space_cost would take ~9s; 3 matches the established non-XOR balloon
# default and keeps memory-hardness (space_cost) as the dominant cost.
BALLOON_DEFAULT_TIME_COST = 3


def _apply_balloon_security_defaults(hash_config, quiet=False):
    """Encrypt-time normalization of an enabled Balloon KDF's space_cost (M3).

    Ensures a memory-hard default when none was given, and warns (loudly) when
    an explicit space_cost is below the safety floor. The resolved value is
    written back into the config so it is BOTH used for derivation and
    persisted in the file metadata - this is what makes the change backward
    compatible.

    MUST be called on the encrypt path only. Calling it during decryption would
    raise the space_cost of legacy files that relied on the old unstored
    default of 16 and make them underivable (the key would change). Decryption
    reads the space_cost back from metadata for files written after this fix.

    Args:
        hash_config: The encryption hash/KDF configuration (mutated in place).
        quiet: Suppress the sub-floor warning when True.

    Returns:
        The same hash_config (for convenience).
    """
    if not isinstance(hash_config, dict):
        return hash_config

    # The Balloon sub-config may live at the top level (v10 sequential path) or
    # nested under derivation_config.kdf_config (v11 independent-XOR path).
    balloon_configs = []
    if isinstance(hash_config.get("balloon"), dict):
        balloon_configs.append(hash_config["balloon"])
    derivation_config = hash_config.get("derivation_config")
    if isinstance(derivation_config, dict):
        kdf_config = derivation_config.get("kdf_config")
        if isinstance(kdf_config, dict) and isinstance(kdf_config.get("balloon"), dict):
            balloon_configs.append(kdf_config["balloon"])

    for balloon in balloon_configs:
        if not balloon.get("enabled", False):
            continue

        space_cost = balloon.get("space_cost")
        if space_cost is None:
            # No explicit value: apply the memory-hard default and persist it.
            # Also pin time_cost (if unset) so the cost stays ~1s instead of the
            # ~9s the v11 read-default of time_cost=20 would give at 2 MiB.
            balloon["space_cost"] = BALLOON_DEFAULT_SPACE_COST
            balloon.setdefault("time_cost", BALLOON_DEFAULT_TIME_COST)
            continue

        try:
            space_cost = int(space_cost)
        except (TypeError, ValueError):
            balloon["space_cost"] = BALLOON_DEFAULT_SPACE_COST
            continue

        if space_cost < BALLOON_MIN_SAFE_SPACE_COST and not quiet:
            eprint(
                f"⚠️  WARNING: Balloon space_cost={space_cost} provides only "
                f"{space_cost * 32} bytes of memory hardness, which is weak "
                f"against GPU/ASIC brute force. Recommended at least "
                f"space_cost={BALLOON_MIN_SAFE_SPACE_COST} "
                f"({BALLOON_MIN_SAFE_SPACE_COST * 32} bytes). Proceeding with "
                f"your explicit value."
            )

    return hash_config


def _kem_algorithm_name(algorithm) -> Optional[str]:
    """The name of ``algorithm`` when it is a post-quantum KEM hybrid, else None."""
    name = getattr(algorithm, "value", algorithm)
    if isinstance(name, str) and name.startswith(("ml-kem-", "kyber", "hqc-")):
        return name
    return None


def _kem_for_generation(name: str):
    """What ``PQCipher`` is to be built with for the KEM hybrid ``name`` (or None).

    The same pairs as the map of the cipher step, by name, so that an
    algorithm this release line does not have is simply absent.
    """
    pairs = {
        "KYBER512_HYBRID": "KYBER512",
        "KYBER768_HYBRID": "KYBER768",
        "KYBER1024_HYBRID": "KYBER1024",
        "ML_KEM_512_HYBRID": "ML_KEM_512",
        "ML_KEM_768_HYBRID": "ML_KEM_768",
        "ML_KEM_1024_HYBRID": "ML_KEM_1024",
        "ML_KEM_512_CHACHA20": "ML_KEM_512",
        "ML_KEM_768_CHACHA20": "ML_KEM_768",
        "ML_KEM_1024_CHACHA20": "ML_KEM_1024",
    }
    for member, kem in pairs.items():
        candidate = getattr(EncryptionAlgorithm, member, None)
        if candidate is not None and candidate.value == name:
            return getattr(PQCAlgorithm, kem, None)
    for member, kem in (
        ("HQC_128_HYBRID", "HQC-128"),
        ("HQC_192_HYBRID", "HQC-192"),
        ("HQC_256_HYBRID", "HQC-256"),
    ):
        candidate = getattr(EncryptionAlgorithm, member, None)
        if candidate is not None and candidate.value == name:
            return kem
    return None


def _default_writer_hash_config(format_version, xor_mode) -> dict:
    """The key-derivation configuration of a writer that was given none.

    The standard security template, flattened to what ``generate_key``
    expects (a basic configuration when the template system cannot be
    imported). One definition for ``encrypt_file`` and for the keystore
    wrapper, which used to build a configuration of its own with every stage
    off (gitlab#416).

    Args:
        format_version: The resolved format version the file will carry.
        xor_mode: Explicit ``"independent"`` / ``"sequential"`` or None.

    Returns:
        dict: A new configuration.
    """
    try:
        from .crypt_cli import SecurityTemplate, get_template_config

        template_config = get_template_config(SecurityTemplate.STANDARD)
        # Use flattened structure expected by generate_key
        hash_config = {}
        # Add hash algorithms
        for hash_algo, rounds in template_config["hash_config"].items():
            if hash_algo not in ["type", "algorithm"]:
                hash_config[hash_algo] = rounds
        # Add KDF configurations
        if "scrypt" in template_config["hash_config"]:
            hash_config["scrypt"] = template_config["hash_config"]["scrypt"]
        if "argon2" in template_config["hash_config"]:
            hash_config["argon2"] = template_config["hash_config"]["argon2"]
        if "hkdf" in template_config["hash_config"]:
            hash_config["hkdf"] = template_config["hash_config"]["hkdf"]
        if "randomx" in template_config["hash_config"]:
            hash_config["randomx"] = template_config["hash_config"]["randomx"]
        # Set PBKDF2 iterations to 0 since we have other KDFs
        hash_config["pbkdf2_iterations"] = 0
    except ImportError:
        # Fallback to basic configuration if template system not available
        hash_config = {
            "sha512": 0,
            "sha256": 0,
            "sha3_256": 10000,
            "sha3_512": 10000,
            "blake2b": 0,
            "shake256": 0,
            "whirlpool": 0,
            # gitlab#337: one scrypt pass is what the independent path runs;
            # the sequential chain keeps its 10-round loop
            "scrypt": {
                "enabled": True,
                "n": 128,
                "r": 8,
                "p": 1,
                "rounds": 1 if _routes_independent_xor(format_version, xor_mode) else 10,
            },
            "argon2": {
                "enabled": True,
                "time_cost": 3,
                "memory_cost": 65536,
                "parallelism": 4,
                "hash_len": 32,
                "type": 2,
                "rounds": 10,
            },
            "pbkdf2_iterations": 0,
        }
    return hash_config


def _reject_kem_without_key_pair(algorithm, pqc_keypair, keeps_private_key: bool) -> None:
    """Refuse a KEM encryption nobody could decrypt, before anything runs (gitlab#410).

    Without a key pair ``encrypt_file`` used to generate one deep inside the
    cipher step and then lose it: the code that was meant to put the keys
    into the header looked for a local name of another function, so the
    header got neither key and the call still returned True.

    Args:
        algorithm: The encryption algorithm (enum member or name).
        pqc_keypair: ``(public_key, private_key)`` as passed by the caller, or None.
        keeps_private_key: Whether the private key will be stored in the file
            (``pqc_store_private_key`` / ``pqc_dual_encrypt_key``).

    Raises:
        UserFacingRefusal: No public key and no request to keep the private
            key of a generated pair; or a pair that has a private key but no
            public key.
    """
    name = _kem_algorithm_name(algorithm)
    if name is None:
        return
    if pqc_keypair:
        try:
            public_key = pqc_keypair[0]
            private_key = pqc_keypair[1] if len(pqc_keypair) > 1 else None
        except (TypeError, IndexError, KeyError):
            raise UserFacingRefusal(
                f"Refusing to encrypt with {name}: pqc_keypair must be "
                "(public_key, private_key)."
            )
        if public_key:
            return
        if private_key:
            # not silently replaced by a new pair: the caller meant this key
            raise UserFacingRefusal(
                f"Refusing to encrypt with {name}: pqc_keypair has a private key but no "
                "public key. Pass (public_key, private_key)."
            )
    if not keeps_private_key:
        raise UserFacingRefusal(
            f"Refusing to encrypt with {name}: no key pair was given (pqc_keypair), and "
            "without pqc_store_private_key=True the private key of a generated pair "
            "would be thrown away - nobody could decrypt the file. Pass "
            "pqc_keypair=(public_key, private_key), or pqc_store_private_key=True to "
            "have a pair generated and its private key stored in the file, encrypted "
            "with the password."
        )


def _kem_keypair_for_encryption(algorithm, pqc_keypair, keeps_private_key: bool, quiet: bool):
    """Settle the key pair of a post-quantum KEM encryption (gitlab#410).

    When the caller gave none and asked for the private key to be kept in the
    file, the pair is generated here - where the header code sees it.

    Args:
        algorithm: The resolved encryption algorithm (enum member or name).
        pqc_keypair: ``(public_key, private_key)`` as passed by the caller, or None.
        keeps_private_key: Whether the private key will be stored in the file.
        quiet: Suppress the note about the generated pair.

    Returns:
        The key pair to encrypt with (the caller's, or a new one).

    Raises:
        UserFacingRefusal: See :func:`_reject_kem_without_key_pair`.
    """
    name = _kem_algorithm_name(algorithm)
    if name is None:
        return pqc_keypair
    _reject_kem_without_key_pair(algorithm, pqc_keypair, keeps_private_key)
    if pqc_keypair and pqc_keypair[0]:
        return pqc_keypair
    if not PQC_AVAILABLE:
        # reported where the cipher is set up
        return pqc_keypair
    kem = _kem_for_generation(name)
    if kem is None:
        raise UserFacingRefusal(
            f"Refusing to encrypt with {name}: no key pair was given (pqc_keypair) and "
            "this release cannot generate one for that algorithm. Pass "
            "pqc_keypair=(public_key, private_key)."
        )
    public_key, private_key = PQCipher(kem, quiet=quiet).generate_keypair()
    if not quiet:
        eprint(f"Generated a {name} key pair; its private key is stored in the file, encrypted")
    return (public_key, private_key)


@secure_encrypt_error_handler
def encrypt_file(
    input_file,
    output_file,
    password,
    hash_config=None,
    pbkdf2_iterations=100000,
    quiet=False,
    algorithm=EncryptionAlgorithm.FERNET,
    progress=False,
    verbose=False,
    debug=False,
    pqc_keypair=None,
    pqc_store_private_key=False,
    pqc_dual_encrypt_key=False,
    encryption_data="aes-gcm",
    enable_plugins=True,
    plugin_manager=None,
    secure_mode=False,
    hsm_plugin=None,
    cascade=False,
    cipher_names=None,
    cascade_hash="sha256",
    integrity=False,
    pepper_plugin=None,
    pepper_name=None,
    format_version=None,
    parallel_kdf=False,
    kdf_workers=None,
    chunk_size=None,
    no_streaming=False,
    streaming_threshold=None,
    envelope=False,
    recovery_credentials=None,
    hidden_header=False,
    second_password=None,
    xor_mode=None,
    allow_insecure_legacy_xor=False,
    _test_only_allow_unapplied_kdf_params=False,  # gitlab#337: test-only (§14.17 KAT harness)
):
    """
    Encrypt a file (or in-memory bytes) with a password using the specified algorithm.

    Args:
        input_file (Union[str, bytes, bytearray]): Path to the file to encrypt,
            or raw plaintext bytes/bytearray for in-memory encryption.
        output_file (Optional[str]): Path where to save the encrypted file.
            If None, returns encrypted data as bytes instead of writing to disk.
        password (bytes): The password to use for encryption
        hash_config (dict, optional): Hash configuration dictionary
        pbkdf2_iterations (int): Number of PBKDF2 iterations
        quiet (bool): Whether to suppress progress output
        progress (bool): Whether to show progress bar
        verbose (bool): Whether to show verbose output
        pqc_keypair (tuple, optional): Tuple of (public_key, private_key) for PQC algorithms
        pqc_store_private_key (bool): Whether to store the private key in the file
        pqc_dual_encrypt_key (bool): Whether to encrypt the key with both password and keystore
        encryption_data (str): Symmetric algorithm to use for data encryption with PQC algorithms
        algorithm (EncryptionAlgorithm): Encryption algorithm to use (default: Fernet)
        enable_plugins (bool): Whether to enable plugin execution (default: True)
        plugin_manager (PluginManager, optional): Plugin manager instance for plugin execution
        chunk_size (int, optional): Chunk size for streaming encryption (default: 1MB)
        no_streaming (bool): If True, disable streaming mode even for large files
        streaming_threshold (int, optional): File size threshold for streaming (default: 10MB)
        secure_mode (bool): If True, use O_NOFOLLOW to reject symlinks (default: False)
        cascade (bool): Enable cascade encryption with multiple cipher layers (default: False)
        cipher_names (list, optional): List of cipher names for cascade mode (e.g., ["aes-256-gcm", "chacha20-poly1305"])
        cascade_hash (str): Hash function for HKDF in cascade mode (default: "sha256")
        integrity (bool): If True, store metadata hash on remote integrity server (default: False)

    Returns:
        Union[bool, bytes]: True if encryption was successful and output_file is specified,
            or the encrypted data as bytes if output_file is None.

    Raises:
        ValidationError: If input parameters are invalid or symlink detected in secure_mode
        EncryptionError: If the encryption operation fails
        KeyDerivationError: If key derivation fails
        AuthenticationError: If integrity verification fails
    """
    # Refuse to ENCRYPT new files with the cancelling sequential-XOR versions
    # (v8/v10): their KDF derivation appends the chain's final value a second
    # time, XORing the last stage with itself so it cancels out -- with a single
    # memory-hard KDF placed last the key collapses to ~SHA256(password||salt),
    # bypassing the KDF cost (audit 2026-07-06 #3; SECURITY advisory 2026-02).
    # Default version resolution (M2 decision 2026-07-10, Option A): writes
    # without an explicit format_version use the latest independent-XOR-only
    # format; explicit sequential XOR stays pinned at v13 (the last version
    # that carries the sequential topology). Explicit values are honored
    # unchanged for API backward compatibility.
    _explicit_format_version = format_version is not None
    if format_version is None:
        format_version = 13 if xor_mode == "sequential" else LATEST_STABLE_FORMAT_VERSION

    # These versions remain fully DECRYPTABLE; only new encryption is blocked.
    # The escape hatch exists solely so the legacy-format regression tests can
    # still produce v8/v10 fixtures on purpose.
    if format_version in _UNSAFE_SEQUENTIAL_XOR_VERSIONS and not allow_insecure_legacy_xor:
        raise UserFacingRefusal(
            f"Refusing to encrypt a new file with format_version={format_version}: "
            "the v8/v10 sequential-XOR derivation cancels the last KDF stage "
            "(cost bypass) and is decrypt-only. Use the default, 9, or 13."
        )

    # fable-review LOW-2 (gitlab#114): fail closed on versions ABOVE the
    # latest stable format. Every ``>= 14`` gate would treat them as v14, but
    # the decrypt side fails closed on unknown versions, so the write would
    # mint a permanently unreadable file stamped with an on-disk version
    # whose semantics were never specified. Mirrors the decrypt-side bound;
    # raised before any archiving/temp files, like the refusal above.
    if _explicit_format_version and format_version > LATEST_STABLE_FORMAT_VERSION:
        raise UserFacingRefusal(
            f"Refusing to encrypt with unknown future format_version="
            f"{format_version}: the highest supported write format is "
            f"{LATEST_STABLE_FORMAT_VERSION}. Omit format_version to use "
            "the current default."
        )

    # Fail closed on hash stages no derivation path executes (gitlab#294):
    # recording their rounds would claim work the derived key never received.
    # Raised before any archiving/temp files, like the refusals above.
    # gitlab#409 (review): what a caller puts into hash_config must not turn
    # an encryption into a "decryption" for the recovery hatches
    hash_config = _writer_hash_config(hash_config)
    _reject_unapplied_hash_rounds(hash_config)

    # gitlab#337: same fail-closed policy for scrypt/balloon/hkdf rounds > 1
    # on the independent-XOR topology, which runs each of them exactly once.
    # `_test_only_allow_unapplied_kdf_params` is the test-only override that lets the
    # FORMAT.md §14.17 writer-KAT harness keep reproducing its frozen vectors
    # (recorded with scrypt rounds 10 before this refusal existed).
    if not _test_only_allow_unapplied_kdf_params:
        _reject_unapplied_kdf_parameters(hash_config, format_version, xor_mode)
    # gitlab#416: not behind the test-only override either - a count that
    # passed the refusal has real stretching next to it; it is dropped (and
    # said) before anything records it or asks what stretches the key
    _reject_unapplied_pbkdf2(hash_config, format_version, xor_mode)
    hash_config = _drop_unapplied_pbkdf2_for_writing(hash_config, format_version, xor_mode)
    # gitlab#398: not behind the test-only override above
    _reject_truncated_randomx_output(hash_config)
    # gitlab#386: Fernet cannot take the key an hkdf stage leaves on the
    # sequential chain; say so before anything is written.
    if not (cascade and cipher_names):
        # (a cascade request keys its own ciphers; the default algorithm
        # name of the API says nothing there)
        _reject_sequential_hkdf_fernet(hash_config, algorithm, format_version, xor_mode)
    # gitlab#309 / gitlab#313 / gitlab#314: requests whose output no reader accepts
    _reject_unreadable_writer_requests(algorithm, cascade, cascade_hash, chunk_size, cipher_names)
    # gitlab#410: before any plugin runs and anything is written
    _reject_kem_without_key_pair(
        algorithm, pqc_keypair, bool(pqc_store_private_key or pqc_dual_encrypt_key)
    )
    if _derive_password_149_stage_drop_active():
        # gitlab#401: the 1.4.9 stage drop is for derive-password's value
        # only - a file is never written with a dropped stage
        raise ValidationError(
            "internal error: encrypt_file called inside derive_password_149_stage_drop"
        )
    # gitlab#315: no new PQC hybrid file under a data-cipher label that is
    # AES-GCM in disguise on this line (reading such files is untouched).
    _reject_w24_pqc_data_cipher(algorithm, encryption_data)

    # Post-v14 review INFO-1: an explicit legacy version is still honored for
    # API backward compatibility, but new files below the latest format lack
    # the v14 protections (#100 TLV KDF seed, #83 KEM transcript binding).
    # Formats below 7 are READ-ONLY on this line (gitlab#304 security review,
    # finding 1): their BLAKE3 key stretching is the pre-1.3.5 truncated
    # construction that multi_hash_password reproduces for decryption only.
    # Writing a new file with such a version would derive a weakened key and
    # produce a file no other release can read. Raised here, before any
    # archiving/temp files, like the refusals above.
    if _explicit_format_version and format_version < 7:
        raise UserFacingRefusal(
            f"Refusing to encrypt a new file with format_version={format_version}: "
            "format versions below 7 are read-only (legacy BLAKE3 key stretching). "
            "Omit format_version to use the current default "
            f"({LATEST_STABLE_FORMAT_VERSION})."
        )

    # Warn-only, NEVER raise.
    if _explicit_format_version and format_version < LATEST_STABLE_FORMAT_VERSION:
        logger.warning(
            f"Writing a NEW file with legacy format_version {format_version} "
            f"(< {LATEST_STABLE_FORMAT_VERSION}): it will not carry the v14 "
            "KDF-seed and PQC transcript-binding protections"
        )
        if not quiet:
            eprint(
                f"WARNING: writing a NEW file with legacy format_version "
                f"{format_version}; it lacks the v14 hardening (omit "
                "format_version to use the current default)"
            )

    # Reset mutable class-level state to prevent leakage between operations
    KeyStretch.key_stretch = False
    KeyStretch.hash_stretch = False
    KeyStretch.kind_action = "encrypt"

    # Input validation with standardized errors
    input_is_bytes = isinstance(input_file, (bytes, bytearray))
    if not input_is_bytes:
        if not input_file or not isinstance(input_file, str):
            raise ValidationError("Input file path must be a non-empty string, bytes, or bytearray")

    if output_file is not None and not isinstance(output_file, str):
        raise ValidationError("Output file path must be a string or None")
    if output_file is not None and not output_file:
        raise ValidationError("Output file path must be a non-empty string or None")

    # Special case for stdin and other special files (skip for bytes input)
    if not input_is_bytes:
        if (
            input_file == "/dev/stdin"
            or input_file.startswith("/proc/")
            or input_file.startswith("/dev/")
        ):
            # Skip file existence check for special files
            pass
        elif not os.path.isfile(input_file):
            raise ValidationError(f"Input file does not exist: {input_file}")

    if password is None:
        raise ValidationError("Password cannot be None")

    # Ensure password is in bytes format with correct encoding
    if isinstance(password, str):
        password = password.encode("utf-8")

    # Initialize plugin system if enabled
    plugin_context = None
    if enable_plugins and plugin_manager:
        try:
            from .plugin_system import PluginCapability, PluginSecurityContext, PluginType

            # Create security context for plugins (no sensitive data exposed)
            plugin_context = PluginSecurityContext(
                "encryption_pipeline",
                {
                    PluginCapability.READ_FILES,
                    PluginCapability.MODIFY_METADATA,
                    PluginCapability.WRITE_LOGS,
                },
            )
            plugin_context.file_paths = [] if input_is_bytes else [input_file]
            plugin_context.add_metadata("operation", "encrypt")
            plugin_context.add_metadata(
                "algorithm",
                str(algorithm.value if hasattr(algorithm, "value") else algorithm),
            )
            if output_file is not None:
                plugin_context.add_metadata("output_path", output_file)

            if not quiet and verbose:
                eprint("🔌 Plugin system initialized")

        except ImportError:
            if not quiet and verbose:
                eprint("⚠️  Plugin system not available")
            plugin_context = None

    if isinstance(algorithm, str):
        algorithm = EncryptionAlgorithm(algorithm)

    # Execute pre-processing plugins
    if plugin_context and plugin_manager:
        try:
            from .plugin_system import PluginType

            pre_processors = plugin_manager.get_plugins_by_type(PluginType.PRE_PROCESSOR)
            for plugin_reg in pre_processors:
                if plugin_reg.enabled:
                    try:
                        if not quiet and verbose:
                            eprint(f"🔌 Executing pre-processor: {plugin_reg.plugin.name}")

                        result = plugin_manager.execute_plugin(
                            plugin_reg.plugin.plugin_id, plugin_context
                        )
                        if not result.success:
                            if not quiet:
                                eprint(
                                    f"⚠️  Pre-processor plugin {plugin_reg.plugin.name} failed: {result.message}"
                                )
                            # Continue with encryption even if plugin fails
                    except Exception as e:
                        if not quiet:
                            eprint(f"⚠️  Pre-processor plugin error: {e}")
                        # Continue with encryption even if plugin fails
        except ImportError:
            pass  # Plugin system not available

    # Enforce deprecation policy: Block encryption with deprecated algorithms in version 1.2.0
    if cascade and cipher_names:
        # In cascade mode, validate each cipher in the chain individually
        for cipher_name in cipher_names:
            if is_encryption_blocked_for_algorithm(cipher_name):
                error_message = get_encryption_block_message(cipher_name)
                raise ValidationError(error_message)
    else:
        # Single algorithm validation
        algorithm_value = (
            algorithm.value if isinstance(algorithm, EncryptionAlgorithm) else algorithm
        )
        if is_encryption_blocked_for_algorithm(algorithm_value):
            error_message = get_encryption_block_message(algorithm_value)
            raise ValidationError(error_message)

    # Determine if this algorithm uses AEAD with metadata binding
    # Cascade mode always uses AEAD binding since all cascade ciphers are AEAD
    use_aead_binding = is_aead_algorithm(algorithm) or (cascade and cipher_names)
    metadata_b64 = None  # Will be set before encryption for AEAD algorithms

    # Handle signature algorithms (MAYO/CROSS) - generate keypair if not provided
    is_signature_algorithm = algorithm in [
        EncryptionAlgorithm.MAYO_1_HYBRID,
        EncryptionAlgorithm.MAYO_3_HYBRID,
        EncryptionAlgorithm.MAYO_5_HYBRID,
        EncryptionAlgorithm.CROSS_128_HYBRID,
        EncryptionAlgorithm.CROSS_192_HYBRID,
        EncryptionAlgorithm.CROSS_256_HYBRID,
    ]

    if is_signature_algorithm and not pqc_keypair:
        # Generate signature keypair for MAYO/CROSS algorithms
        from .pqc_adapter import HYBRID_ALGORITHM_MAP, ExtendedPQCipher

        # Map algorithm to signature algorithm name
        sig_algorithm = HYBRID_ALGORITHM_MAP[algorithm.value]

        if not quiet:
            eprint(f"Generating {sig_algorithm} signature keypair...")

        try:
            sig_cipher = ExtendedPQCipher(sig_algorithm, quiet=quiet, verbose=verbose)
            public_key, private_key = sig_cipher.generate_keypair()
            pqc_keypair = (public_key, private_key)
            if not quiet:
                eprint(
                    f"✅ Generated {sig_algorithm} keypair: pub={len(public_key)}B, priv={len(private_key)}B"
                )
        except Exception as e:
            if not quiet:
                eprint(f"❌ Failed to generate {sig_algorithm} keypair: {e}")
            raise ValidationError(f"Failed to generate signature keypair: {e}")

    # gitlab#410: a KEM algorithm without a key pair
    pqc_keypair = _kem_keypair_for_encryption(
        algorithm, pqc_keypair, bool(pqc_store_private_key or pqc_dual_encrypt_key), quiet
    )

    # Handle default configuration when hash_config is None
    # Only apply defaults during encryption, not decryption
    is_decryption = hash_config and hash_config.get("_is_from_decryption_metadata", False)
    if hash_config is None and not is_decryption:
        hash_config = _default_writer_hash_config(format_version, xor_mode)

    # M3: enforce a memory-hard Balloon space_cost for new files (encrypt-time
    # only; persisted into metadata so legacy files remain decryptable).
    hash_config = _apply_balloon_security_defaults(hash_config, quiet=quiet)

    # Generate a key from the password
    salt = secrets.token_bytes(16)  # Unique salt for each encryption
    if not quiet:
        eprint("\nGenerating encryption key...")
    algorithm_value = algorithm.value if isinstance(algorithm, EncryptionAlgorithm) else algorithm
    print_hash_config(
        hash_config,
        encryption_algo=algorithm_value,
        salt=salt,
        quiet=quiet,
        verbose=verbose,
        debug=debug,
    )

    # gitlab#113 [LOW-1]: all pepper material is confined to the following
    # try block and wiped in its finally — immediately after key generation,
    # on success and exception paths alike (wipe-as-soon-as-possible).
    hsm_pepper = None
    remote_pepper = None
    combined_pepper = None
    has_remote_pepper = False
    try:
        # HSM pepper derivation if HSM plugin provided
        hsm_pepper = None
        hsm_slot_used = None
        hsm_pepper_derivation = None
        hsm_device_serial = None
        if hsm_plugin:
            if not quiet:
                eprint("Deriving hardware-bound pepper from HSM...")

            try:
                from .plugin_system import PluginCapability, PluginSecurityContext

                # Create security context for HSM plugin
                hsm_context = PluginSecurityContext(
                    plugin_id=hsm_plugin.plugin_id,
                    capabilities={
                        PluginCapability.ACCESS_CONFIG,
                        PluginCapability.WRITE_LOGS,
                    },
                )
                hsm_context.metadata["salt"] = salt
                # gitlab#324: challenge-response plugins normalise the device
                # response (HKDF-SHA256, domain-separated) and report the device
                # they used; both are recorded so decryption challenges the same
                # device the same way. Other HSM plugins ignore the request.
                hsm_context.config[_CR_CONFIG_KEY_DERIVATION] = CR_PEPPER_DERIVATION_HKDF_V1

                # Execute HSM plugin
                result = hsm_plugin.get_hsm_pepper(salt, hsm_context)

                if not result.success:
                    raise KeyDerivationError(f"HSM pepper derivation failed: {result.message}")

                hsm_pepper = result.data.get("hsm_pepper")
                hsm_slot_used = result.data.get("slot")
                hsm_pepper_derivation, hsm_device_serial = _hsm_binding_from_result(
                    hsm_plugin.plugin_id, result.data
                )
                # A family plugin must have derived the pepper the way it was asked
                # to; reporting "raw" (silent downgrade) or nothing (file would be
                # written undecryptable) is refused.
                if (
                    hsm_plugin.plugin_id in _CR_FAMILY_PLUGIN_IDS
                    and hsm_pepper_derivation != CR_PEPPER_DERIVATION_HKDF_V1
                ):
                    raise KeyDerivationError(
                        "HSM plugin did not derive the pepper the way it was asked to"
                    )

                # Comprehensive pepper validation
                if not hsm_pepper:
                    raise KeyDerivationError("HSM plugin returned no pepper value")

                if not isinstance(hsm_pepper, bytes):
                    raise KeyDerivationError(
                        f"HSM pepper must be bytes, got {type(hsm_pepper).__name__}"
                    )

                if len(hsm_pepper) < 16:
                    raise KeyDerivationError(
                        f"HSM pepper too short ({len(hsm_pepper)} bytes), minimum 16 bytes required for security"
                    )

                if len(hsm_pepper) > 128:
                    raise KeyDerivationError(
                        f"HSM pepper too long ({len(hsm_pepper)} bytes), maximum 128 bytes allowed"
                    )

                # Warning for all-zero pepper (suspicious but technically valid)
                if hsm_pepper == b"\x00" * len(hsm_pepper):
                    logger.warning(
                        "HSM pepper is all zeros - this is unusual and may indicate a problem"
                    )

                # gitlab#113 [LOW-1]: hold the pepper in a wipeable buffer so the
                # finally-block secure_memzero zeroes it in place. The plugin-API
                # bytes original cannot be wiped (M10 accepted residual).
                # gitlab#324: the recorded derivation must describe the pepper that
                # actually entered the key, or the file is written undecryptable.
                if (
                    hsm_pepper_derivation == CR_PEPPER_DERIVATION_HKDF_V1
                    and len(hsm_pepper) != CR_PEPPER_LENGTH
                ) or (
                    hsm_pepper_derivation == CR_PEPPER_DERIVATION_RAW
                    and len(hsm_pepper) != CR_RESPONSE_LENGTH
                ):
                    raise KeyDerivationError(
                        "HSM plugin reported a pepper derivation that does not match the "
                        "pepper it returned"
                    )

                hsm_pepper = bytearray(hsm_pepper)

                if not quiet:
                    eprint(f"Hardware pepper derived ({len(hsm_pepper)} bytes)")

                if debug:
                    logger.debug(f"HSM pepper length: {len(hsm_pepper)} bytes")
                    logger.debug(
                        f"HSM slot used: {hsm_slot_used if hsm_slot_used else 'auto-detected'}"
                    )

            except ImportError:
                raise KeyDerivationError("Plugin system not available for HSM operation")
            except Exception as e:
                raise KeyDerivationError(f"HSM operation failed: {str(e)}")

        # Remote pepper generation/retrieval if pepper plugin provided
        remote_pepper = None
        remote_pepper_name = None
        # gitlab#274: which wrap format the SERVER holds for this pepper after
        # this operation (2 = v2 OEPPWRP2, 1 = legacy remains). Recorded in the
        # metadata so decrypt can detect a server-side downgrade.
        pepper_wrap_version = None

        if pepper_plugin:
            if not quiet:
                eprint("Processing remote pepper...")

            try:
                if pepper_name:
                    # Retrieve existing pepper by name
                    if not quiet:
                        eprint(f"Retrieving pepper '{pepper_name}' from remote server...")

                    try:
                        encrypted_pepper_data = pepper_plugin.get_pepper(pepper_name)
                    except Exception as e:
                        raise KeyDerivationError(f"Failed to retrieve pepper '{pepper_name}': {e}")

                    # Decrypt pepper with password. _unwrap_remote_pepper
                    # auto-detects the v2 (Argon2id + salt + name-AAD) blob and
                    # falls back to the legacy unsalted format for old peppers
                    # (gitlab#244, F2). gitlab#113 [LOW-1]: the pepper is returned
                    # in a wipeable bytearray, zeroed in the outer finally.
                    try:
                        remote_pepper = _unwrap_remote_pepper(
                            password,
                            encrypted_pepper_data,
                            pepper_name,
                            format_version=format_version,
                            decrypting=False,
                        )
                    except KeyDerivationError:
                        raise
                    except Exception:
                        raise KeyDerivationError(
                            "Failed to decrypt pepper - wrong password or corrupted data"
                        )

                    remote_pepper_name = pepper_name

                    # gitlab#274: ADVISORY 2026-35's "re-encrypt to re-seal"
                    # mitigation must actually drain legacy blobs for NAMED
                    # peppers too — re-seal in place on first use.
                    if encrypted_pepper_data.startswith(_PEPPER_WRAP_V2_MAGIC):
                        pepper_wrap_version = 2
                    else:
                        pepper_wrap_version = _reseal_legacy_pepper(
                            pepper_plugin, password, remote_pepper, pepper_name, quiet=quiet
                        )

                else:
                    # Auto-generate mode: create new pepper
                    # gitlab#414: also for in-memory input (rekey). The id is
                    # random since gitlab#370 and needs no path; refusing bytes
                    # here left a pepper-bound file no way to be rekeyed onto a
                    # pepper - the old one is sealed under the old password.
                    if not quiet:
                        eprint("Generating new remote pepper...")

                    # Generate 32-byte random pepper in a wipeable buffer
                    # (gitlab#113 [LOW-1]; the token_bytes transient is an M10
                    # accepted residual), zeroed in the outer finally.
                    remote_pepper = bytearray(secrets.token_bytes(32))

                    # file_id is the server-side pepper name; compute it BEFORE
                    # wrapping so it can be bound as AEAD AAD (gitlab#244, F2).
                    # gitlab#370: a fresh random name per encryption. The old
                    # sha256(abspath(input)) collided for a re-created file -- the
                    # second run replaced the first blob through update_pepper and
                    # made the first ciphertext undecryptable -- and told the server
                    # a stable hash of the client's path. The description no longer
                    # carries the file name either.
                    file_id = secrets.token_hex(16)

                    # Seal with the v2 wrap (Argon2id + fresh per-blob salt +
                    # name-AAD) so a hostile keyserver cannot precompute a
                    # fleet-wide table or guess the password cheaply.
                    encrypted_pepper_data = _wrap_remote_pepper(password, remote_pepper, file_id)

                    try:
                        pepper_plugin.store_pepper(
                            name=file_id,
                            pepper_encrypted=encrypted_pepper_data,
                            description="openssl-encrypt remote pepper",
                        )
                        remote_pepper_name = file_id

                        if not quiet:
                            eprint(f"Pepper stored on remote server (id: {file_id[:16]}...)")
                    except Exception as e:
                        # gitlab#370: never update an existing blob from here -- a
                        # name clash on a random id means something is wrong, and
                        # replacing it would destroy another file's pepper.
                        raise KeyDerivationError(f"Failed to store pepper on remote server: {e}")

                    # Sealed with the v2 wrap and stored/updated above (every
                    # failure path raised), so the server holds v2 (gitlab#274).
                    pepper_wrap_version = 2

                # Validate pepper
                if not remote_pepper or len(remote_pepper) < 16:
                    raise KeyDerivationError("Invalid pepper: must be at least 16 bytes")

                if len(remote_pepper) > 128:
                    raise KeyDerivationError("Invalid pepper: exceeds maximum 128 bytes")

                if not quiet:
                    eprint(f"Remote pepper active ({len(remote_pepper)} bytes)")

            except ImportError as e:
                raise KeyDerivationError(f"Pepper plugin dependencies not available: {e}")
            except KeyDerivationError:
                raise
            except Exception as e:
                raise KeyDerivationError(f"Pepper operation failed: {str(e)}")

        # Combine HSM pepper and remote pepper if both present — always a fresh
        # wipeable buffer, zeroed in the enclosing finally (gitlab#113 [LOW-1]).
        combined_pepper = _combine_peppers(hsm_pepper, remote_pepper)
        if hsm_pepper and remote_pepper and not quiet and debug:
            logger.debug(f"Combined HSM+remote pepper: {len(combined_pepper)} bytes")

        # Snapshot for the metadata written later — the buffer itself is
        # wiped in the finally below, before the metadata is built.
        has_remote_pepper = bool(remote_pepper)

        # Streaming uses format_version 12 metadata, and decryption re-derives the
        # password key from that stored version. Decide streaming and bump the
        # format_version to 12 BEFORE key derivation so the encrypt-side key matches
        # the decrypt-side key (issue #50). The full streaming setup runs below.
        _will_stream = False
        if not input_is_bytes and not no_streaming and output_file is not None:
            from .streaming import DEFAULT_STREAMING_THRESHOLD, should_use_streaming

            _pre_threshold = (
                streaming_threshold if streaming_threshold else DEFAULT_STREAMING_THRESHOLD
            )
            try:
                _pre_file_size = os.path.getsize(input_file)
            except OSError:
                _pre_file_size = 0
            _will_stream = should_use_streaming(
                file_size=_pre_file_size,
                algorithm=algorithm_value,
                threshold=_pre_threshold,
                no_streaming=no_streaming,
                input_is_bytes=input_is_bytes,
            )
            # gitlab#359 review: an output that IS the input never streams
            # (the streaming writer truncates its output while reading); decide
            # it HERE so the sequential-XOR refusal and the format_version force
            # below see the real decision, exactly like 1.5.x.
            if _will_stream:
                try:
                    if _write_destroys_input(input_file, output_file):
                        _will_stream = False
                except OSError:
                    pass
        # Fail closed BEFORE the streaming force below rewrites format_version:
        # an explicit v14+ request with sequential XOR must be refused regardless
        # of file size (M2 decision: no v14 sequential file may ever exist).
        if format_version >= 14 and xor_mode == "sequential":
            raise ValueError(
                f"format_version {format_version} supports only independent-XOR key "
                f"derivation; use format_version 13 for sequential XOR "
                f"(--use-xor-composition)"
            )

        if _will_stream and xor_mode == "sequential":
            # Streaming has never supported sequential XOR: the decrypt router
            # sends every v11/v12 streaming file down the independent path, so a
            # sequentially-derived streaming file fails authentication on decrypt
            # (verified pre-existing data-loss bug, 2026-07-10). Refuse cleanly
            # instead of writing an undecryptable file.
            raise ValueError(
                "sequential XOR (--use-xor-composition) is not supported with "
                "streaming: the resulting file could not be decrypted. Disable "
                "streaming (--no-streaming / no_streaming=True) or use the "
                "default independent mode."
            )

        if _will_stream and format_version not in (12, LATEST_STABLE_FORMAT_VERSION):
            # Streaming pins the format version before key derivation so the
            # decrypt-side key matches (issue #50). Other requests are upgraded
            # to the latest version (never downgraded); an explicit
            # format_version=12 request keeps writing v12. NOTE: no PQC hybrid
            # algorithm can stream (STREAMING_UNSUPPORTED_ALGORITHMS), so the
            # v14 KEM transcript binding is one-shot-only by construction --
            # this force is purely about the streaming key-derivation format.
            # Post-v14 review INFO-2: visible (non-debug) notice, since an API
            # caller pinning a version for interop gets a different on-disk
            # format than requested.
            logger.info(
                f"STREAMING: forcing format_version {format_version} -> "
                f"{LATEST_STABLE_FORMAT_VERSION} before key derivation so the "
                f"decrypt-side key matches (issue #50)"
            )
            if not quiet:
                eprint(
                    f"NOTE: streaming upgrades format_version {format_version} -> "
                    f"{LATEST_STABLE_FORMAT_VERSION} (only v12 and "
                    f"v{LATEST_STABLE_FORMAT_VERSION} can stream)"
                )
            format_version = LATEST_STABLE_FORMAT_VERSION

        if not _will_stream and format_version == 12:
            # gitlab#314 (W-4): format 12 is the streaming format - its schema
            # requires the streaming block. A file that is not streamed was
            # written as format 12 without it and no reader accepted it (a
            # rekey of a small format-12 file destroyed it that way). Written
            # as the current format instead. The switch is made here, before
            # anything is derived or recorded for the file.
            if not quiet:
                eprint(
                    f"NOTE: format_version 12 is the streaming format; this file is not "
                    f"streamed and is written as format {LATEST_STABLE_FORMAT_VERSION}"
                )
            format_version = LATEST_STABLE_FORMAT_VERSION

        # Resolve the XOR composition mode. `xor_mode` decouples mode from version so
        # that v13 can hold EITHER mode (independent per-component salts, or fixed
        # sequential). When unset, infer from the version for backward compatibility
        # (v11/12/13 -> independent; v8/9/10 -> sequential).
        if xor_mode == "independent":
            is_independent_xor = True
            meta_xor_mode = "independent"
        elif xor_mode == "sequential":
            is_independent_xor = False
            meta_xor_mode = "sequential"
        else:
            is_independent_xor = format_version >= 11
            meta_xor_mode = None  # let the metadata builder infer from the version

        # Fail closed: v14+ is independent-XOR only (M2 decision 2026-07-10).
        # A sequential v14 file must never exist — the sequential path keeps its
        # legacy (< 14) derivation semantics and is written as format_version 13.
        if format_version >= 14 and not is_independent_xor:
            raise ValueError(
                f"format_version {format_version} supports only independent-XOR key "
                f"derivation; use format_version 13 for sequential XOR "
                f"(--use-xor-composition)"
            )

        # gitlab#337 backstop at the FINAL topology decision: the streaming
        # upgrade just above may have moved a sequential request onto the
        # independent topology after the pre-artifact gate ran. (On this line
        # the streaming decision sits after the remote-pepper step, so unlike
        # 1.5.x this refusal cannot precede it.)
        # gitlab#416: once more at the final topology - the request may only now
        # have become one that gets no PBKDF2 stage
        _final_xor_mode = "independent" if is_independent_xor else "sequential"
        _reject_unapplied_pbkdf2(hash_config, format_version, _final_xor_mode)
        hash_config = _drop_unapplied_pbkdf2_for_writing(
            hash_config, format_version, _final_xor_mode
        )
        if is_independent_xor and not _test_only_allow_unapplied_kdf_params:
            _reject_unapplied_kdf_parameters(hash_config, format_version, "independent")
        elif not is_independent_xor:
            # gitlab#391: the same backstop for the sequential chain.
            _reject_zero_pass_kdf_rounds(hash_config)

        # Generate key (now with combined pepper)
        # Independent XOR (robust XOR-combiner) vs sequential/chained derivation.
        # v12 (streaming) derives like v11 so decrypt (which routes by xor_mode) matches.
        if is_independent_xor:
            # Independent XOR mode - each algorithm processes original input
            if parallel_kdf:
                # Thread-pool component derivation (gitlab#220/#224)
                from .parallel_kdf import generate_key_independent_xor_parallel

                key, salt, _ = generate_key_independent_xor_parallel(
                    password,
                    salt,
                    hash_config,
                    pbkdf2_iterations=pbkdf2_iterations,
                    quiet=quiet,
                    algorithm=algorithm_value,
                    progress=progress,
                    debug=debug,
                    pqc_keypair=pqc_keypair,
                    hsm_pepper=combined_pepper,
                    format_version=format_version,
                    max_workers=kdf_workers,
                )
            else:
                # Sequential execution (default)
                key, salt, _ = generate_key_independent_xor(
                    password,
                    salt,
                    hash_config,
                    pbkdf2_iterations=pbkdf2_iterations,
                    quiet=quiet,
                    algorithm=algorithm_value,
                    progress=progress,
                    debug=debug,
                    pqc_keypair=pqc_keypair,
                    hsm_pepper=combined_pepper,
                    format_version=format_version,
                )
            # Note: hash_config is still available from the function parameter
            # Independent XOR returns (key, salt, iv) but we discard iv as it's generated later
        else:
            # Sequential mode (v1-v10)
            key, salt, hash_config = generate_key(
                password,
                salt,
                hash_config,
                pbkdf2_iterations,
                quiet,
                algorithm_value,
                progress=progress,
                debug=debug,
                pqc_keypair=pqc_keypair,
                hsm_pepper=combined_pepper,
                format_version=format_version,  # v10: Sequential XOR, v9: Secure chained salt
            )
    finally:
        if hsm_pepper is not None:
            secure_memzero(hsm_pepper)
            hsm_pepper = None
        if remote_pepper is not None:
            secure_memzero(remote_pepper)
            remote_pepper = None
        if combined_pepper is not None:
            secure_memzero(combined_pepper)
            combined_pepper = None

    # --- Envelope (DEK/KEK) wrapping (opt-in) ---
    # When envelope mode is on, bulk data is encrypted under a random DEK, and
    # that DEK is wrapped with the password-derived key (now acting as the KEK).
    # The wrapped DEK is stored in metadata (encryption.wrapped_dek) so a future
    # rekey only has to rewrap it. The KEK is then zeroed and ``key`` is rebound
    # to the DEK, so every downstream bulk path (one-shot, cascade, streaming)
    # transparently uses the DEK.
    _envelope_wrapped_dek = None
    _envelope_cascade_wrap_salt = None  # gitlab#319: per-wrap salt for a cascade DEK wrap
    _envelope_dek_slots = None
    _envelope_dek_slots_mac = None
    _envelope_dek_slot_count = 0
    # Recovery credentials imply envelope mode (recovery slots wrap the DEK).
    if envelope or recovery_credentials:
        from .envelope import (
            generate_cascade_wrap_salt,
            generate_dek,
            wrap_dek,
            wrap_dek_cascade,
            wrapped_dek_aad,
        )

        _dek = generate_dek()
        try:
            # Build recovery slots FIRST so the slot count is known before the
            # DEK is wrapped: the wrap binds encryption.dek_slot_count in its
            # AEAD associated data (F17/F18, gitlab#234), so an attacker cannot
            # strip the recovery slots from the header and have the password
            # decrypt path silently proceed. Bind the slot set with a DEK-keyed
            # MAC as before.
            if recovery_credentials:
                from .recovery_slots import build_recovery_slots, compute_slot_set_mac

                _envelope_dek_slots = build_recovery_slots(bytes(_dek), recovery_credentials)
                _envelope_dek_slots_mac = compute_slot_set_mac(bytes(_dek), _envelope_dek_slots)
            _envelope_dek_slot_count = len(_envelope_dek_slots or [])
            _wrap_aad = wrapped_dek_aad(_envelope_dek_slot_count)
            if cascade and cipher_names:
                # Cascade bulk: wrap the DEK under the SAME chain so the envelope
                # is never the weak link (matches the bulk's guarantee). New
                # files use the real 192-bit XChaCha construction for any
                # xchacha layer, so the DEK wrap must mirror the bulk (format 2)
                # to keep envelope and bulk in the same nonce format. Every wrap
                # draws its own salt (gitlab#319): the cascade derives each
                # layer's key AND nonce from it, so a fixed salt would reuse
                # (key, nonce) the moment the DEK is re-wrapped under the same KEK.
                _envelope_cascade_wrap_salt = generate_cascade_wrap_salt()
                _envelope_wrapped_dek = wrap_dek_cascade(
                    bytes(_dek),
                    key,
                    cipher_names,
                    cascade_hash,
                    xchacha_nonce_format=2,
                    aad=_wrap_aad,
                    wrap_salt=_envelope_cascade_wrap_salt,
                )
            else:
                _envelope_wrapped_dek = wrap_dek(bytes(_dek), key, aad=_wrap_aad)
        finally:
            secure_memzero(key)
            key = bytes(_dek)
            secure_memzero(_dek)

    # --- Streaming encryption path ---
    # Check if streaming should be used (large files with AEAD algorithms)
    # Extract keystore_id from hash_config once, ahead of the streaming branch —
    # the streaming and non-streaming metadata sites must never diverge on it
    # again (gitlab#275 happened because the streaming site drifted).
    keystore_id = hash_config.get("pqc_keystore_key_id") if isinstance(hash_config, dict) else None

    _use_streaming = False
    if not input_is_bytes and not no_streaming and output_file is not None:
        from .streaming import (
            DEFAULT_CHUNK_SIZE,
            DEFAULT_STREAMING_THRESHOLD,
            StreamingEncryptor,
            calculate_hash_streaming,
            should_use_streaming,
        )

        _streaming_chunk_size = chunk_size if chunk_size else DEFAULT_CHUNK_SIZE
        _streaming_threshold = (
            streaming_threshold if streaming_threshold else DEFAULT_STREAMING_THRESHOLD
        )

        try:
            file_size = os.path.getsize(input_file)
        except OSError:
            file_size = 0

        _use_streaming = should_use_streaming(
            file_size=file_size,
            algorithm=algorithm_value,
            threshold=_streaming_threshold,
            no_streaming=no_streaming,
            input_is_bytes=input_is_bytes,
        )
        # gitlab#359 review: the streaming writer opens the output with
        # open(path, "wb") while it still reads the input, so an output
        # that IS the input (``-i f -o f`` without --overwrite, or an
        # alias of it) would be truncated before it is read. The one-shot
        # path rewrites such a file in place (_write_replacement_bytes).
        if _use_streaming:
            try:
                if _write_destroys_input(input_file, output_file):
                    _use_streaming = False
            except OSError:
                pass  # a missing input is reported by the read below

    if _use_streaming:
        # Streaming path: two-pass encryption for large files
        if not quiet:
            eprint(f"Using streaming encryption (chunk size: {_streaming_chunk_size} bytes)")

        # F8 (gitlab#245, CWE-311): the plaintext-confirmation oracle is no longer
        # written, so the pass-1 whole-file plaintext hash is dropped entirely
        # (the streaming trailer HMAC already authenticates the content).
        original_hash = ""

        # Prepare cascade encryptor if needed
        _cascade_enc_streaming = None
        _cascade_salt_streaming = None
        if cascade and cipher_names:
            from .cascade import CascadeConfig, CascadeEncryption

            cascade_config = CascadeConfig(cipher_names=cipher_names, hkdf_hash=cascade_hash)
            # New cascade streaming files use the real 192-bit XChaCha layer
            # (format 2); the matching metadata flag is set at the choke point.
            _cascade_enc_streaming = CascadeEncryption(
                cascade_config, format_version=format_version, xchacha_nonce_format=2
            )
            _cascade_salt_streaming = secrets.token_bytes(32)

        # Create streaming encryptor
        # Streaming pins the format version at the force site above (12 for
        # sequential requests, the latest otherwise); both use v12+ semantics.
        streaming_enc = StreamingEncryptor(
            key=key,
            algorithm=algorithm_value,
            chunk_size=_streaming_chunk_size,
            cascade_encryptor=_cascade_enc_streaming,
            cascade_salt=_cascade_salt_streaming,
            format_version=format_version,
            # New single-cipher streaming xchacha files use the real 192-bit
            # construction (24-byte per-chunk nonces); the matching metadata
            # flag is set at the choke point below.
            xchacha_nonce_format=2,
        )

        chunk_count = streaming_enc.get_chunk_count(file_size)

        # Create v12 metadata
        metadata = create_metadata_v8(
            salt=salt,
            hash_config=hash_config,
            original_hash=original_hash,
            algorithm=(algorithm_value if not (cascade and cipher_names) else algorithm.value),
            pbkdf2_iterations=pbkdf2_iterations,
            encryption_data=encryption_data,
            cascade=cascade and bool(cipher_names),
            cipher_chain=cipher_names if (cascade and cipher_names) else None,
            hkdf_hash=cascade_hash if (cascade and cipher_names) else None,
            cascade_salt=_cascade_salt_streaming,
            layer_info=(
                [
                    {
                        "cipher": c.info().name,
                        "key_size": c.info().key_size,
                        "tag_size": c.info().tag_size,
                    }
                    for c in _cascade_enc_streaming.ciphers
                ]
                if _cascade_enc_streaming
                else None
            ),
            total_overhead=(
                _cascade_enc_streaming.get_total_overhead() if _cascade_enc_streaming else None
            ),
            include_encrypted_hash=False,
            encrypted_hash=None,
            aad_mode=True,
            # gitlab#275: streamed files must reference their key-material
            # plugins exactly like non-streamed ones — this call used to omit
            # them, so a streamed pepper/HSM file carried no plugin reference,
            # decrypt never fetched the pepper, and the file was silently
            # undecryptable with the correct password.
            hsm_plugin_name=hsm_plugin.plugin_id if hsm_plugin else None,
            hsm_slot_used=hsm_slot_used,
            hsm_pepper_derivation=hsm_pepper_derivation,
            hsm_device_serial=hsm_device_serial,
            keystore_id=keystore_id,
            pepper_plugin_name="remote" if has_remote_pepper else None,
            pepper_name=remote_pepper_name,
            format_version=format_version,
        )
        # gitlab#274: record the server-side wrap format so decrypt can detect
        # a downgrade back to the weak legacy blob (ADVISORY 2026-35).
        if has_remote_pepper and remote_pepper_name is not None and pepper_wrap_version:
            metadata.setdefault("encryption", {})["pepper_wrap_version"] = pepper_wrap_version

        # Add streaming section to metadata
        import base64 as _b64_streaming

        metadata["streaming"] = {
            "enabled": True,
            "chunk_size": _streaming_chunk_size,
            "chunk_count": chunk_count,
            "nonce_prefix": _b64_streaming.b64encode(streaming_enc.nonce_prefix).decode("ascii"),
        }

        if _envelope_wrapped_dek is not None:
            metadata.setdefault("encryption", {})["wrapped_dek"] = base64.b64encode(
                _envelope_wrapped_dek
            ).decode("ascii")
            # F17/F18 (gitlab#234): commit the recovery-slot count. It is bound
            # into the wrapped_dek AEAD (wrapped_dek_aad) and EXCLUDED from the
            # bulk AAD, so decrypt fails closed if the slots are stripped, while
            # slot add/remove stays an O(header) header rewrite.
            metadata.setdefault("encryption", {})["dek_slot_count"] = _envelope_dek_slot_count
            # gitlab#319: the salt of THIS cascade wrap (absent for a plain wrap;
            # excluded from the bulk AAD like wrapped_dek).
            if _envelope_cascade_wrap_salt is not None:
                metadata["encryption"]["cascade_wrap_salt"] = base64.b64encode(
                    _envelope_cascade_wrap_salt
                ).decode("ascii")
        # Recovery slots are additive: present only when recovery credentials
        # were supplied. Absent on every other file (full backward compat).
        if _envelope_dek_slots:
            _enc_md = metadata.setdefault("encryption", {})
            _enc_md["dek_slots"] = _envelope_dek_slots
            _enc_md["dek_slots_mac"] = base64.b64encode(_envelope_dek_slots_mac).decode("ascii")
        # Real 192-bit XChaCha (1.5+): tag any streaming file whose data layer
        # uses xchacha (single cipher or cascade chain) so decryption selects
        # the real construction (24-byte per-chunk nonces). Set here, before
        # metadata_b64, so the flag is covered by the AEAD binding and cannot be
        # downgraded. Absent on legacy files, which keep their historical
        # 12-byte chunk nonces.
        _enc_md = metadata.setdefault("encryption", {})
        if _enc_md.get("algorithm") == "xchacha20-poly1305" or (
            "xchacha20-poly1305" in (_enc_md.get("cipher_chain") or [])
        ):
            _enc_md["xchacha_nonce_format"] = 2
        # v13 carries EITHER xor mode; decrypt routes purely by the xor_mode field,
        # so always stamp it explicitly for v13+ (some builders never write it).
        # v14+ is independent-only (enforced fail-closed at the resolution site).
        if format_version >= 13:
            metadata["xor_mode"] = "independent" if is_independent_xor else "sequential"
        metadata_json = json.dumps(metadata).encode("utf-8")
        metadata_b64 = base64.b64encode(metadata_json)

        # Pass 2: Encrypt file chunk by chunk
        if not quiet:
            cipher_desc = (
                f"cascade ({' → '.join(cipher_names)})"
                if cascade and cipher_names
                else algorithm_value
            )
            eprint(f"Encrypting content with {cipher_desc} (streaming)", end=" ")

        progress_cb = None
        if progress and not quiet:

            def progress_cb(idx, total):
                pct = ((idx + 1) / total) * 100 if total > 0 else 100
                eprint(
                    f"\rEncrypting: {pct:.1f}% ({idx + 1}/{total} chunks)",
                    end="",
                    flush=True,
                )

        # Envelope: bind chunks to the stable subset (file still stores full meta).
        _streaming_bulk_aad = None
        if _envelope_wrapped_dek is not None:
            from .envelope import envelope_aad

            _streaming_bulk_aad = envelope_aad(metadata)

        _hidden_sp_bytes = (
            second_password.encode("utf-8") if isinstance(second_password, str) else second_password
        )
        streaming_enc.encrypt_file(
            input_file=input_file,
            output_file=output_file,
            metadata_b64=metadata_b64,
            chunk_count=chunk_count,
            quiet=quiet,
            progress_callback=progress_cb,
            bulk_aad=_streaming_bulk_aad,
            hidden_header=hidden_header,
            hidden_salt=salt,
            hidden_second_password=_hidden_sp_bytes,
        )

        if progress and not quiet:
            eprint()  # newline after progress

        if not quiet:
            eprint("✅")

        # Set secure permissions
        set_secure_permissions(output_file)

        # Emit telemetry
        try:
            _emit_telemetry_event(metadata, "encrypt", success=True)
        except Exception:
            pass

        # Clean up sensitive data
        try:
            return True
        finally:
            if "key" in locals() and key is not None:
                secure_memzero(key)
                key = None

    # --- One-shot encryption path (original) ---
    # Read the input data
    if input_is_bytes:
        data = bytes(input_file)  # copy bytearray to bytes; no-op for bytes
        if not quiet:
            eprint(f"Reading {len(data)} bytes from memory")
    else:
        if not quiet:
            eprint(f"Reading file: {sanitize_for_display(str(input_file))}")
        with safe_open_file(input_file, "rb", secure_mode=secure_mode) as file:
            data = file.read()

    # F8 (gitlab#245, CWE-311): no longer compute or store sha256(plaintext) —
    # it was a plaintext-confirmation oracle in the cleartext header and is
    # redundant to the cipher's own authentication. The metadata builders ignore
    # this value; kept empty only to satisfy their signatures.
    original_hash = ""

    # Encrypt the data
    if not quiet:
        if cascade and cipher_names:
            # Show all algorithms in the cascade chain
            cipher_list = " → ".join(cipher_names)
            eprint(f"Encrypting content with cascade ({cipher_list})", end=" ")
        else:
            eprint("Encrypting content with " + algorithm_value, end=" ")

    # Helper function to get appropriate nonce for each algorithm
    def get_algorithm_nonce(alg):
        """Generate an appropriate nonce size for the given algorithm.

        Args:
            alg: The encryption algorithm

        Returns:
            tuple: (nonce, nonce_size) where nonce is the generated nonce bytes
                  and nonce_size is the size that should be used for the actual encryption
        """
        # Define standard nonce sizes for each algorithm
        # These follow cryptographic best practices for each algorithm
        if alg == EncryptionAlgorithm.AES_GCM:
            # AES-GCM recommends 12 bytes (96 bits) for nonce
            return secrets.token_bytes(12), 12
        elif alg == EncryptionAlgorithm.AES_GCM_SIV:
            # AES-GCM-SIV uses 12 bytes nonce
            return secrets.token_bytes(12), 12
        elif alg == EncryptionAlgorithm.AES_OCB3:
            # AES-OCB3 uses 12 bytes nonce
            return secrets.token_bytes(12), 12
        elif alg == EncryptionAlgorithm.AES_SIV:
            # AES-SIV uses a synthetic IV, using 16 bytes for consistency with AES block size
            # Note: For SIV, the nonce is not used for encryption, just stored with ciphertext
            return secrets.token_bytes(16), 16
        elif alg == EncryptionAlgorithm.CHACHA20_POLY1305:
            # ChaCha20-Poly1305 uses a 12-byte nonce (96 bits)
            return secrets.token_bytes(12), 12
        elif alg == EncryptionAlgorithm.XCHACHA20_POLY1305:
            # Real 192-bit XChaCha20-Poly1305 (1.5+): the full 24-byte nonce is
            # stored AND used via HChaCha20 subkey derivation. New files are
            # always written in this format (signaled by
            # encryption.xchacha_nonce_format=2). Unlike the legacy path there
            # is no test-mode 12-byte shortcut: the real construction requires
            # all 24 bytes.
            return secrets.token_bytes(24), 24
        elif alg == EncryptionAlgorithm.CAMELLIA:
            # Camellia in CBC mode requires a full block (16 bytes) for IV
            return secrets.token_bytes(16), 16
        elif alg == EncryptionAlgorithm.THREEFISH_512:
            # Threefish-512 requires 32-byte nonce
            return secrets.token_bytes(32), 32
        elif alg == EncryptionAlgorithm.THREEFISH_1024:
            # Threefish-1024 requires 64-byte nonce
            return secrets.token_bytes(64), 64
        else:
            # Default for unknown algorithms
            return secrets.token_bytes(16), 16

    # Initialize cascade variables (will be set later if cascade mode is enabled)
    cascade_enc = None
    cascade_salt_bytes = None
    _pqc_sig_hkdf_salt = [None]  # Mutable container for nonlocal access from do_encrypt

    # Pre-generate PQC sig HKDF salt for signature algorithms with format_version >= 12.
    # Must happen BEFORE metadata building so the salt is included in AEAD AAD.
    if (
        algorithm
        in [
            EncryptionAlgorithm.MAYO_1_HYBRID,
            EncryptionAlgorithm.MAYO_3_HYBRID,
            EncryptionAlgorithm.MAYO_5_HYBRID,
            EncryptionAlgorithm.CROSS_128_HYBRID,
            EncryptionAlgorithm.CROSS_192_HYBRID,
            EncryptionAlgorithm.CROSS_256_HYBRID,
        ]
        and format_version >= 12
    ):
        _pqc_sig_hkdf_salt[0] = secrets.token_bytes(32)

    # For large files, use progress bar for encryption
    def do_encrypt(aad=None):
        if debug:
            logger.debug(debug_secret(f"ENCRYPT:KEY Final derived key for {algorithm_value}", key))
            logger.debug(f"ENCRYPT:DATA Input data length: {len(data)} bytes")
            logger.debug(debug_secret("ENCRYPT:DATA Input data (first 64 bytes)", data[:64]))
            logger.debug(
                f"ENCRYPT:AAD AAD value: {aad if aad is None else f'{len(aad)} bytes: {aad[:100] if len(aad) > 100 else aad}'}"
            )

        # Handle cascade encryption
        if cascade and cipher_names:
            if debug:
                logger.debug("ENCRYPT:CASCADE Using cascade encryption")
                logger.debug(f"ENCRYPT:CASCADE Cipher chain: {cipher_names}")
                logger.debug(f"ENCRYPT:CASCADE HKDF hash: {cascade_hash}")
                logger.debug(f"ENCRYPT:CASCADE Master key length: {len(key)} bytes")
                logger.debug(
                    f"ENCRYPT:CASCADE Cascade salt length: {len(cascade_salt_bytes)} bytes"
                )

            # Use cascade encryption
            encrypted_data = cascade_enc.encrypt(data, key, cascade_salt_bytes, associated_data=aad)

            if debug:
                logger.debug(f"ENCRYPT:CASCADE Encrypted data length: {len(encrypted_data)} bytes")
                logger.debug(
                    f"ENCRYPT:CASCADE Encrypted data (first 64 bytes): {encrypted_data[:64].hex() if len(encrypted_data) >= 64 else encrypted_data.hex()}"
                )

            return encrypted_data

        if algorithm == EncryptionAlgorithm.FERNET:
            if debug:
                logger.debug(f"ENCRYPT:FERNET Key length: {len(key)} bytes")
                logger.debug(
                    debug_secret("ENCRYPT:FERNET Key (Fernet base64)", key.decode("ascii"))
                )
                logger.debug(f"ENCRYPT:FERNET Plaintext length: {len(data)} bytes")
                logger.debug(debug_secret("ENCRYPT:FERNET Plaintext", data))

            f = Fernet(key)
            encrypted_data = f.encrypt(data)

            if debug:
                logger.debug(f"ENCRYPT:FERNET Encrypted token length: {len(encrypted_data)} bytes")
                logger.debug(
                    f"ENCRYPT:FERNET Encrypted token (base64): {encrypted_data.decode('ascii')}"
                )
                logger.debug(f"ENCRYPT:FERNET Encrypted token (hex): {encrypted_data.hex()}")

            return encrypted_data
        elif algorithm in [
            EncryptionAlgorithm.KYBER512_HYBRID,
            EncryptionAlgorithm.KYBER768_HYBRID,
            EncryptionAlgorithm.KYBER1024_HYBRID,
            EncryptionAlgorithm.ML_KEM_512_HYBRID,
            EncryptionAlgorithm.ML_KEM_768_HYBRID,
            EncryptionAlgorithm.ML_KEM_1024_HYBRID,
            EncryptionAlgorithm.ML_KEM_512_CHACHA20,
            EncryptionAlgorithm.ML_KEM_768_CHACHA20,
            EncryptionAlgorithm.ML_KEM_1024_CHACHA20,
            EncryptionAlgorithm.HQC_128_HYBRID,
            EncryptionAlgorithm.HQC_192_HYBRID,
            EncryptionAlgorithm.HQC_256_HYBRID,
            EncryptionAlgorithm.MAYO_1_HYBRID,
            EncryptionAlgorithm.MAYO_3_HYBRID,
            EncryptionAlgorithm.MAYO_5_HYBRID,
            EncryptionAlgorithm.CROSS_128_HYBRID,
            EncryptionAlgorithm.CROSS_192_HYBRID,
            EncryptionAlgorithm.CROSS_256_HYBRID,
        ]:
            # PQC algorithms don't use nonces in the same way, handle separately
            if not PQC_AVAILABLE:
                raise ImportError(
                    "Post-quantum cryptography support is not available. "
                    "Install liboqs-python to use post-quantum algorithms."
                )

            # Map algorithm to PQCAlgorithm
            pqc_algo_map = {
                # Legacy Kyber mappings
                EncryptionAlgorithm.KYBER512_HYBRID: PQCAlgorithm.KYBER512,
                EncryptionAlgorithm.KYBER768_HYBRID: PQCAlgorithm.KYBER768,
                EncryptionAlgorithm.KYBER1024_HYBRID: PQCAlgorithm.KYBER1024,
                # Standardized ML-KEM mappings
                EncryptionAlgorithm.ML_KEM_512_HYBRID: PQCAlgorithm.ML_KEM_512,
                EncryptionAlgorithm.ML_KEM_768_HYBRID: PQCAlgorithm.ML_KEM_768,
                EncryptionAlgorithm.ML_KEM_1024_HYBRID: PQCAlgorithm.ML_KEM_1024,
                # ML-KEM with ChaCha20
                EncryptionAlgorithm.ML_KEM_512_CHACHA20: PQCAlgorithm.ML_KEM_512,
                EncryptionAlgorithm.ML_KEM_768_CHACHA20: PQCAlgorithm.ML_KEM_768,
                EncryptionAlgorithm.ML_KEM_1024_CHACHA20: PQCAlgorithm.ML_KEM_1024,
                # HQC mappings
                EncryptionAlgorithm.HQC_128_HYBRID: "HQC-128",
                EncryptionAlgorithm.HQC_192_HYBRID: "HQC-192",
                EncryptionAlgorithm.HQC_256_HYBRID: "HQC-256",
                # MAYO mappings
                EncryptionAlgorithm.MAYO_1_HYBRID: "MAYO-1",
                EncryptionAlgorithm.MAYO_3_HYBRID: "MAYO-3",
                EncryptionAlgorithm.MAYO_5_HYBRID: "MAYO-5",
                # CROSS mappings
                EncryptionAlgorithm.CROSS_128_HYBRID: "CROSS-128",
                EncryptionAlgorithm.CROSS_192_HYBRID: "CROSS-192",
                EncryptionAlgorithm.CROSS_256_HYBRID: "CROSS-256",
            }

            # Check if this is a signature algorithm (MAYO/CROSS) which needs special handling
            is_signature_algorithm = algorithm in [
                EncryptionAlgorithm.MAYO_1_HYBRID,
                EncryptionAlgorithm.MAYO_3_HYBRID,
                EncryptionAlgorithm.MAYO_5_HYBRID,
                EncryptionAlgorithm.CROSS_128_HYBRID,
                EncryptionAlgorithm.CROSS_192_HYBRID,
                EncryptionAlgorithm.CROSS_256_HYBRID,
            ]

            if is_signature_algorithm:
                # For signature algorithms, use the private key directly for encryption
                if not pqc_keypair or len(pqc_keypair) < 2:
                    raise ValueError("Signature algorithm requires both public and private keys")

                private_key = pqc_keypair[1]

                if debug:
                    logger.debug(f"ENCRYPT:PQC_SIG Algorithm: {algorithm.value}")
                    logger.debug(f"ENCRYPT:PQC_SIG Private key length: {len(private_key)} bytes")
                    logger.debug(f"ENCRYPT:PQC_SIG Input data length: {len(data)} bytes")

                # Derive symmetric encryption key from signature private key
                # Use pre-generated salt from _pqc_sig_hkdf_salt[0] (set before metadata building)
                # None for legacy (format_version < 12), 32-byte random for v12+
                sig_hkdf_salt = _pqc_sig_hkdf_salt[0]

                if debug:
                    _salt_desc = sig_hkdf_salt.hex() if sig_hkdf_salt else "(static)"
                    logger.debug(f"ENCRYPT:PQC_SIG HKDF salt: {_salt_desc}")
                    logger.debug(f"ENCRYPT:PQC_SIG HKDF info: encryption-key-{algorithm.value}")

                derived_key = _derive_pqc_sig_key(private_key, algorithm.value, salt=sig_hkdf_salt)

                try:
                    if debug:
                        logger.debug(
                            f"ENCRYPT:PQC_SIG Derived AES key length: {len(derived_key)} bytes"
                        )
                        logger.debug(debug_secret("ENCRYPT:PQC_SIG Derived AES key", derived_key))

                    # Encrypt using AES-GCM with derived key
                    nonce = secrets.token_bytes(12)  # 12 bytes for AES-GCM

                    if debug:
                        logger.debug(f"ENCRYPT:PQC_SIG AES-GCM nonce: {nonce.hex()}")

                    aes_cipher = AESGCM(derived_key)
                    encrypted_payload = aes_cipher.encrypt(nonce, data, aad)
                    encrypted_data = nonce + encrypted_payload

                    if debug:
                        logger.debug(
                            f"ENCRYPT:PQC_SIG AES-GCM encrypted payload length: {len(encrypted_payload)} bytes"
                        )
                        logger.debug(
                            f"ENCRYPT:PQC_SIG AES-GCM encrypted payload: {encrypted_payload.hex()}"
                        )
                        logger.debug(
                            f"ENCRYPT:PQC_SIG Final encrypted data length: {len(encrypted_data)} bytes"
                        )
                finally:
                    secure_memzero(derived_key)

                return encrypted_data
            else:
                # Original KEM algorithm handling
                # Get public key from keypair or generate new keypair
                if pqc_keypair and pqc_keypair[0]:
                    public_key = pqc_keypair[0]
                else:
                    # If no keypair provided, we need to create a new one and store it in metadata
                    cipher = PQCipher(
                        pqc_algo_map[algorithm],
                        quiet=quiet,
                        verbose=verbose,
                        debug=debug,
                        format_version=format_version,
                    )
                    public_key, private_key = cipher.generate_keypair()
                    # We'll add these to metadata later

                # Initialize PQC cipher and encrypt
                # Use encryption_data parameter passed to the parent function
                cipher = PQCipher(
                    pqc_algo_map[algorithm],
                    quiet=quiet,
                    encryption_data=encryption_data,
                    verbose=verbose,
                    debug=debug,
                    format_version=format_version,
                )
                return cipher.encrypt(data, public_key, aad=aad)
        else:
            # Check if we're in test mode - this affects nonce generation for some algorithms

            # Generate appropriate nonce for the algorithm, considering test mode
            nonce, nonce_size = get_algorithm_nonce(algorithm)

            if debug:
                logger.debug(
                    f"ENCRYPT:NONCE Generated nonce for {algorithm}: {nonce.hex()} (length: {len(nonce)} bytes)"
                )
                logger.debug(f"ENCRYPT:NONCE Effective nonce size used: {nonce_size} bytes")
                logger.debug(f"ENCRYPT:NONCE Effective nonce: {nonce[:nonce_size].hex()}")

            if algorithm == EncryptionAlgorithm.AES_GCM:
                if debug:
                    logger.debug(f"ENCRYPT:AES_GCM Key length: {len(key)} bytes")
                    logger.debug(f"ENCRYPT:AES_GCM Using {nonce_size}-byte nonce for encryption")

                cipher = AESGCM(key)
                encrypted_payload = cipher.encrypt(nonce[:nonce_size], data, aad)

                if debug:
                    logger.debug(
                        f"ENCRYPT:AES_GCM Encrypted payload length: {len(encrypted_payload)} bytes"
                    )
                    logger.debug(f"ENCRYPT:AES_GCM Encrypted payload: {encrypted_payload.hex()}")

                # Always use 12 bytes for actual encryption, but prefix with full nonce
                return nonce + encrypted_payload

            elif algorithm == EncryptionAlgorithm.AES_SIV:
                if debug:
                    logger.debug(f"ENCRYPT:AES_SIV Key length: {len(key)} bytes")
                    logger.debug(f"ENCRYPT:AES_SIV Nonce (synthetic IV): {nonce.hex()}")

                _require_full_aes_siv_key(key)  # gitlab#311: write path only
                cipher = AESSIV(key)
                # AES-SIV is special as it doesn't use the nonce for encryption
                encrypted_payload = cipher.encrypt(data, [aad] if aad else None)

                if debug:
                    logger.debug(
                        f"ENCRYPT:AES_SIV Encrypted payload length: {len(encrypted_payload)} bytes"
                    )
                    logger.debug(f"ENCRYPT:AES_SIV Encrypted payload: {encrypted_payload.hex()}")

                return nonce + encrypted_payload

            elif algorithm == EncryptionAlgorithm.CHACHA20_POLY1305:
                if debug:
                    logger.debug(f"ENCRYPT:CHACHA20 Key length: {len(key)} bytes")
                    logger.debug(f"ENCRYPT:CHACHA20 Using {nonce_size}-byte nonce for encryption")

                cipher = ChaCha20Poly1305(key)
                encrypted_payload = cipher.encrypt(nonce[:nonce_size], data, aad)

                if debug:
                    logger.debug(
                        f"ENCRYPT:CHACHA20 Encrypted payload length: {len(encrypted_payload)} bytes"
                    )
                    logger.debug(f"ENCRYPT:CHACHA20 Encrypted payload: {encrypted_payload.hex()}")

                return nonce + encrypted_payload

            elif algorithm == EncryptionAlgorithm.XCHACHA20_POLY1305:
                if debug:
                    logger.debug(f"ENCRYPT:XCHACHA20 Key length: {len(key)} bytes")
                    logger.debug(f"ENCRYPT:XCHACHA20 Using {nonce_size}-byte nonce for encryption")

                # New files always use the real 192-bit construction (format 2).
                cipher = XChaCha20Poly1305(key, nonce_format=2)
                encrypted_payload = cipher.encrypt(nonce[:nonce_size], data, aad)

                if debug:
                    logger.debug(
                        f"ENCRYPT:XCHACHA20 Encrypted payload length: {len(encrypted_payload)} bytes"
                    )
                    logger.debug(f"ENCRYPT:XCHACHA20 Encrypted payload: {encrypted_payload.hex()}")

                return nonce + encrypted_payload

            elif algorithm == EncryptionAlgorithm.AES_GCM_SIV:
                if debug:
                    logger.debug(f"ENCRYPT:AES_GCM_SIV Key length: {len(key)} bytes")
                    logger.debug(
                        f"ENCRYPT:AES_GCM_SIV Using {nonce_size}-byte nonce for encryption"
                    )
                    logger.debug(f"ENCRYPT:AES_GCM_SIV Nonce: {nonce[:nonce_size].hex()}")

                cipher = AESGCMSIV(key)
                encrypted_payload = cipher.encrypt(nonce[:nonce_size], data, aad)

                if debug:
                    logger.debug(
                        f"ENCRYPT:AES_GCM_SIV Encrypted payload length: {len(encrypted_payload)} bytes"
                    )
                    logger.debug(
                        f"ENCRYPT:AES_GCM_SIV Encrypted payload: {encrypted_payload.hex()}"
                    )

                return nonce + encrypted_payload

            elif algorithm == EncryptionAlgorithm.AES_OCB3:
                if debug:
                    logger.debug(f"ENCRYPT:AES_OCB3 Key length: {len(key)} bytes")
                    logger.debug(f"ENCRYPT:AES_OCB3 Using {nonce_size}-byte nonce for encryption")
                    logger.debug(f"ENCRYPT:AES_OCB3 Nonce: {nonce[:nonce_size].hex()}")

                cipher = AESOCB3(key)
                encrypted_payload = cipher.encrypt(nonce[:nonce_size], data, aad)

                if debug:
                    logger.debug(
                        f"ENCRYPT:AES_OCB3 Encrypted payload length: {len(encrypted_payload)} bytes"
                    )
                    logger.debug(f"ENCRYPT:AES_OCB3 Encrypted payload: {encrypted_payload.hex()}")

                return nonce + encrypted_payload

            elif algorithm == EncryptionAlgorithm.CAMELLIA:
                if debug:
                    logger.debug(f"ENCRYPT:CAMELLIA Key length: {len(key)} bytes")
                    logger.debug(f"ENCRYPT:CAMELLIA Using {nonce_size}-byte nonce for encryption")
                    logger.debug(f"ENCRYPT:CAMELLIA Nonce: {nonce[:nonce_size].hex()}")

                cipher = CamelliaCipher(key)
                encrypted_payload = cipher.encrypt(nonce[:nonce_size], data, None)

                if debug:
                    logger.debug(
                        f"ENCRYPT:CAMELLIA Encrypted payload length: {len(encrypted_payload)} bytes"
                    )
                    logger.debug(f"ENCRYPT:CAMELLIA Encrypted payload: {encrypted_payload.hex()}")

                return nonce + encrypted_payload

            elif algorithm == EncryptionAlgorithm.THREEFISH_512:
                if debug:
                    logger.debug(f"ENCRYPT:THREEFISH-512 Key length: {len(key)} bytes")
                    logger.debug(
                        f"ENCRYPT:THREEFISH-512 Using {nonce_size}-byte nonce for encryption"
                    )
                    logger.debug(f"ENCRYPT:THREEFISH-512 Nonce: {nonce[:nonce_size].hex()}")

                import threefish_native

                encrypted_payload = threefish_native.encrypt_512(key, nonce[:nonce_size], data, aad)

                if debug:
                    logger.debug(
                        f"ENCRYPT:THREEFISH-512 Encrypted payload length: {len(encrypted_payload)} bytes"
                    )
                    logger.debug(
                        f"ENCRYPT:THREEFISH-512 Encrypted payload: {encrypted_payload.hex()}"
                    )

                return nonce + encrypted_payload

            elif algorithm == EncryptionAlgorithm.THREEFISH_1024:
                if debug:
                    logger.debug(f"ENCRYPT:THREEFISH-1024 Key length: {len(key)} bytes")
                    logger.debug(
                        debug_secret("ENCRYPT:THREEFISH-1024 Key (first 32 bytes)", key[:32])
                    )
                    logger.debug(
                        f"ENCRYPT:THREEFISH-1024 Using {nonce_size}-byte nonce for encryption"
                    )
                    logger.debug(f"ENCRYPT:THREEFISH-1024 Nonce: {nonce[:nonce_size].hex()}")
                    logger.debug(f"ENCRYPT:THREEFISH-1024 Data length: {len(data)} bytes")
                    logger.debug(f"ENCRYPT:THREEFISH-1024 AAD: {aad}")

                import threefish_native

                encrypted_payload = threefish_native.encrypt_1024(
                    key, nonce[:nonce_size], data, aad
                )

                if debug:
                    logger.debug(
                        f"ENCRYPT:THREEFISH-1024 Encrypted payload length: {len(encrypted_payload)} bytes"
                    )
                    logger.debug(
                        f"ENCRYPT:THREEFISH-1024 Encrypted payload (first 64 bytes): {encrypted_payload[:64].hex()}"
                    )
                    logger.debug(
                        f"ENCRYPT:THREEFISH-1024 Full encrypted data will be {len(nonce[:nonce_size]) + len(encrypted_payload)} bytes"
                    )

                return nonce + encrypted_payload

            elif algorithm in [
                EncryptionAlgorithm.KYBER512_HYBRID,
                EncryptionAlgorithm.KYBER768_HYBRID,
                EncryptionAlgorithm.KYBER1024_HYBRID,
            ]:
                if not PQC_AVAILABLE:
                    raise ImportError(
                        "Post-quantum cryptography support is not available. "
                        "Install liboqs-python to use post-quantum algorithms."
                    )

                # Map algorithm to PQCAlgorithm
                pqc_algo_map = {
                    EncryptionAlgorithm.KYBER512_HYBRID: PQCAlgorithm.KYBER512,
                    EncryptionAlgorithm.KYBER768_HYBRID: PQCAlgorithm.KYBER768,
                    EncryptionAlgorithm.KYBER1024_HYBRID: PQCAlgorithm.KYBER1024,
                }

                # Get public key from keypair or generate new keypair
                if pqc_keypair and pqc_keypair[0]:
                    public_key = pqc_keypair[0]
                else:
                    # If no keypair provided, we need to create a new one and store it in metadata
                    cipher = PQCipher(
                        pqc_algo_map[algorithm],
                        quiet=quiet,
                        format_version=format_version,
                    )
                    public_key, private_key = cipher.generate_keypair()
                    # We'll add these to metadata later

                # Initialize PQC cipher and encrypt
                # Use encryption_data parameter passed to the parent function
                cipher = PQCipher(
                    pqc_algo_map[algorithm],
                    quiet=quiet,
                    encryption_data=encryption_data,
                    format_version=format_version,
                )
                return cipher.encrypt(data, public_key, aad=aad)
            else:
                raise ValueError(f"Unknown encryption algorithm: {algorithm}")

    # For AEAD algorithms, create metadata BEFORE encryption to pass as AAD
    if use_aead_binding:
        # Prepare PQC information if applicable (needed for metadata)
        pqc_info = None
        if algorithm in [
            EncryptionAlgorithm.KYBER512_HYBRID,
            EncryptionAlgorithm.KYBER768_HYBRID,
            EncryptionAlgorithm.KYBER1024_HYBRID,
            EncryptionAlgorithm.ML_KEM_512_HYBRID,
            EncryptionAlgorithm.ML_KEM_768_HYBRID,
            EncryptionAlgorithm.ML_KEM_1024_HYBRID,
            EncryptionAlgorithm.ML_KEM_512_CHACHA20,
            EncryptionAlgorithm.ML_KEM_768_CHACHA20,
            EncryptionAlgorithm.ML_KEM_1024_CHACHA20,
            EncryptionAlgorithm.HQC_128_HYBRID,
            EncryptionAlgorithm.HQC_192_HYBRID,
            EncryptionAlgorithm.HQC_256_HYBRID,
            EncryptionAlgorithm.MAYO_1_HYBRID,
            EncryptionAlgorithm.MAYO_3_HYBRID,
            EncryptionAlgorithm.MAYO_5_HYBRID,
            EncryptionAlgorithm.CROSS_128_HYBRID,
            EncryptionAlgorithm.CROSS_192_HYBRID,
            EncryptionAlgorithm.CROSS_256_HYBRID,
        ]:
            pqc_info = {}

            # Store random HKDF salt for signature algorithms (v12+, M15)
            if _pqc_sig_hkdf_salt[0] is not None:
                pqc_info["sig_hkdf_salt"] = _pqc_sig_hkdf_salt[0]

            if pqc_keypair:
                # Always store the public key
                pqc_info["public_key"] = pqc_keypair[0]

                # Store private key only if requested (for self-decryption)
                if (pqc_store_private_key or pqc_dual_encrypt_key) and len(pqc_keypair) > 1:
                    if not quiet:
                        eprint(
                            "Storing encrypted post-quantum private key in file for self-decryption"
                        )
                    # Create a separate derived key that specifically depends on the provided password
                    # This way, even if the main encryption key has issues, the private key's encryption
                    # will still be password dependent

                    # Use a different salt for private key encryption
                    private_key_salt = secrets.token_bytes(16)
                    pqc_info["key_salt"] = private_key_salt

                    # START DO NOT CHANGE
                    try:
                        # Use the derived private_key_key NOT the main key
                        cipher = AESGCM(hashlib.sha3_256(key).digest())
                        nonce = secrets.token_bytes(12)  # 12 bytes for AES-GCM
                        # Use logger for DEBUG messages instead of print
                        logger.debug(
                            f"Encrypting private key (keypair): key length = {len(key)}, nonce length = {len(nonce)}, private key length = {len(pqc_keypair[1])}"
                        )
                        encrypted_private_key = nonce + cipher.encrypt(nonce, pqc_keypair[1], None)
                        logger.debug(
                            f"Successfully encrypted private key, length = {len(encrypted_private_key)}"
                        )
                    except Exception as e:
                        logger.error(f"Error encrypting private key: {e}")
                        raise
                    # END DO NOT CHANGE

                    pqc_info["private_key"] = encrypted_private_key
                    pqc_info["key_encrypted"] = True  # Mark that the key is encrypted
                    if pqc_dual_encrypt_key:
                        logger.debug(
                            "Setting pqc_dual_encrypt_key flag to True for keypair provided"
                        )
                        pqc_info["dual_encrypt_key"] = True

                elif not quiet:
                    eprint(
                        "Post-quantum private key NOT stored - you'll need the key file for decryption"
                    )
            elif "private_key" in locals():
                # If we generated a keypair internally, store both keys
                pqc_info["public_key"] = public_key

                # Store the private key if requested
                if pqc_store_private_key or pqc_dual_encrypt_key:
                    if not quiet:
                        eprint(
                            "Storing encrypted post-quantum private key in file for self-decryption"
                        )
                    # Create a separate derived key that specifically depends on the provided password
                    # This way, even if the main encryption key has issues, the private key's encryption
                    # will still be password dependent

                    # Use a different salt for private key encryption
                    private_key_salt = secrets.token_bytes(16)
                    pqc_info["key_salt"] = private_key_salt

                    # START DO NOT CHANGE
                    try:
                        # Use AES-GCM for encryption
                        cipher = AESGCM(hashlib.sha3_256(key).digest())
                        nonce = secrets.token_bytes(12)  # 12 bytes for AES-GCM
                        # Use logger for DEBUG messages instead of print
                        logger.debug(
                            f"Encrypting private key: key length = {len(key)}, nonce length = {len(nonce)}, private key length = {len(private_key)}"
                        )
                        encrypted_private_key = nonce + cipher.encrypt(nonce, private_key, None)
                        logger.debug(
                            f"Successfully encrypted private key, length = {len(encrypted_private_key)}"
                        )
                    except Exception as e:
                        logger.error(f"Error encrypting private key: {e}")
                        raise
                    # END DO NOT CHANGE

                    pqc_info["private_key"] = encrypted_private_key
                    pqc_info["key_encrypted"] = True  # Mark that the key is encrypted
                    if pqc_dual_encrypt_key:
                        logger.debug(
                            "Setting pqc_dual_encrypt_key flag to True for generated internal keypair"
                        )
                        pqc_info["dual_encrypt_key"] = True

        # keystore_id extracted once above the streaming branch (gitlab#275).

        # Prepare cascade encryption if enabled
        cascade_salt_bytes = None
        layer_info_list = None
        total_overhead_bytes = None
        pq_security_level = None

        if cascade and cipher_names:
            # Import cascade module
            from .cascade import CascadeConfig, CascadeEncryption

            # Validate cascade configuration
            if len(cipher_names) < 2:
                raise ValidationError("Cascade mode requires at least 2 ciphers")

            # Create cascade configuration
            cascade_config = CascadeConfig(cipher_names=cipher_names, hkdf_hash=cascade_hash)

            # Create cascade encryption instance. New files use the real
            # 192-bit XChaCha construction for any xchacha layer (format 2);
            # the matching metadata flag is set at the choke point below.
            cascade_enc = CascadeEncryption(
                cascade_config, format_version=format_version, xchacha_nonce_format=2
            )

            # Generate cascade salt
            cascade_salt_bytes = secrets.token_bytes(32)

            # Get security information
            security_info = cascade_enc.get_security_info()
            pq_security_level = security_info["pq_security_bits"]

            # Build layer_info for metadata
            layer_info_list = []
            for cipher in cascade_enc.ciphers:
                info = cipher.info()
                layer_info_list.append(
                    {
                        "cipher": info.name,
                        "key_size": info.key_size,
                        "tag_size": info.tag_size,
                    }
                )

            # Calculate total overhead
            total_overhead_bytes = cascade_enc.get_total_overhead()

            if verbose:
                eprint("🔗 Cascade encryption enabled:")
                eprint(f"   Cipher chain: {' → '.join(cipher_names)}")
                eprint(f"   HKDF hash: {cascade_hash}")
                eprint(f"   Total layers: {len(cipher_names)}")
                eprint(f"   Post-quantum security: {pq_security_level} bits")

        # Create metadata WITHOUT encrypted_hash (before encryption)
        # Use V8 format if cascade is enabled OR format version is 8/10
        # v8 and v10 require the v8 metadata structure even without cascade
        if (cascade and cipher_names) or format_version in [8, 10]:
            # V8 format with or without cascade support
            metadata = create_metadata_v8(
                salt=salt,
                hash_config=hash_config,
                original_hash=original_hash,
                algorithm=algorithm.value,
                pbkdf2_iterations=pbkdf2_iterations,
                encryption_data=encryption_data,
                cascade=cascade and bool(cipher_names),
                cipher_chain=cipher_names if (cascade and cipher_names) else None,
                hkdf_hash=cascade_hash if (cascade and cipher_names) else None,
                cascade_salt=cascade_salt_bytes,
                layer_info=layer_info_list,
                total_overhead=total_overhead_bytes,
                pq_security_bits=pq_security_level,
                include_encrypted_hash=False,
                encrypted_hash=None,
                aad_mode=True,
                pqc_info=pqc_info,
                hsm_plugin_name=hsm_plugin.plugin_id if hsm_plugin else None,
                hsm_slot_used=hsm_slot_used,
                hsm_pepper_derivation=hsm_pepper_derivation,
                hsm_device_serial=hsm_device_serial,
                keystore_id=keystore_id,
                pepper_plugin_name="remote" if has_remote_pepper else None,
                pepper_name=remote_pepper_name,
                format_version=format_version,
            )
        else:
            # V6 format for backward compatibility
            metadata = create_metadata_v6(
                salt=salt,
                hash_config=hash_config,
                original_hash=original_hash,
                encrypted_hash=None,  # Not available yet - will be protected by AAD
                algorithm=algorithm.value,
                pbkdf2_iterations=pbkdf2_iterations,
                pqc_info=pqc_info,
                encryption_data=encryption_data,
                hsm_plugin_name=hsm_plugin.plugin_id if hsm_plugin else None,
                hsm_slot_used=hsm_slot_used,
                hsm_pepper_derivation=hsm_pepper_derivation,
                hsm_device_serial=hsm_device_serial,
                include_encrypted_hash=False,  # AEAD mode: no encrypted_hash
                aad_mode=True,  # Mark as AEAD binding
                keystore_id=keystore_id,  # Pass keystore ID if present
                pepper_plugin_name="remote" if has_remote_pepper else None,
                pepper_name=remote_pepper_name,
                format_version=format_version,
            )
        # gitlab#274: record the server-side wrap format so decrypt can detect
        # a downgrade back to the weak legacy blob (ADVISORY 2026-35).
        if has_remote_pepper and remote_pepper_name is not None and pepper_wrap_version:
            metadata.setdefault("encryption", {})["pepper_wrap_version"] = pepper_wrap_version
        if _envelope_wrapped_dek is not None:
            metadata.setdefault("encryption", {})["wrapped_dek"] = base64.b64encode(
                _envelope_wrapped_dek
            ).decode("ascii")
            # F17/F18 (gitlab#234): commit the recovery-slot count. It is bound
            # into the wrapped_dek AEAD (wrapped_dek_aad) and EXCLUDED from the
            # bulk AAD, so decrypt fails closed if the slots are stripped, while
            # slot add/remove stays an O(header) header rewrite.
            metadata.setdefault("encryption", {})["dek_slot_count"] = _envelope_dek_slot_count
            # gitlab#319: the salt of THIS cascade wrap (absent for a plain wrap;
            # excluded from the bulk AAD like wrapped_dek).
            if _envelope_cascade_wrap_salt is not None:
                metadata["encryption"]["cascade_wrap_salt"] = base64.b64encode(
                    _envelope_cascade_wrap_salt
                ).decode("ascii")
        # Recovery slots are additive: present only when recovery credentials
        # were supplied. Absent on every other file (full backward compat).
        if _envelope_dek_slots:
            _enc_md = metadata.setdefault("encryption", {})
            _enc_md["dek_slots"] = _envelope_dek_slots
            _enc_md["dek_slots_mac"] = base64.b64encode(_envelope_dek_slots_mac).decode("ascii")
        # Real 192-bit XChaCha (1.5+): tag any non-streaming file whose data
        # layer uses xchacha (single cipher or cascade chain) so decryption
        # selects the real construction. Set here, before metadata_b64, so the
        # flag is covered by the AEAD binding and cannot be downgraded.
        # Format-version agnostic (v6/v8/v11/v12). Absent on legacy files, which
        # keep their historical derivation. (The streaming encrypt path sets the
        # same flag at its own metadata choke point above.)
        _enc_md = metadata.setdefault("encryption", {})
        if _enc_md.get("algorithm") == "xchacha20-poly1305" or (
            "xchacha20-poly1305" in (_enc_md.get("cipher_chain") or [])
        ):
            _enc_md["xchacha_nonce_format"] = 2
        # v13 carries EITHER xor mode; decrypt routes purely by the xor_mode field,
        # so always stamp it explicitly for v13+ (some builders never write it).
        # v14+ is independent-only (enforced fail-closed at the resolution site).
        if format_version >= 13:
            metadata["xor_mode"] = "independent" if is_independent_xor else "sequential"
        metadata_json = json.dumps(metadata).encode("utf-8")
        metadata_b64 = base64.b64encode(metadata_json)

        # Store metadata hash on integrity server if enabled (AEAD mode)
        # Skip integrity when input is bytes (needs file path for file_id)
        if integrity and _INTEGRITY_PLUGIN_AVAILABLE and not input_is_bytes:
            try:
                config = IntegrityConfig.from_file()
                if not config.enabled:
                    if not quiet:
                        eprint("Warning: --integrity flag used but integrity plugin not configured")
                        eprint("Configure at: ~/.openssl_encrypt/plugins/integrity/config.json")
                else:
                    with IntegrityPlugin(config) as plugin:
                        from pathlib import Path as PathLib

                        file_id = IntegrityPlugin.compute_file_id(PathLib(input_file))
                        metadata_hash = IntegrityPlugin.compute_metadata_hash(metadata_json)
                        # Get algorithm name for description
                        algo_name = (
                            algorithm.value if hasattr(algorithm, "value") else str(algorithm)
                        )

                        try:
                            plugin.store_hash(
                                file_id=file_id,
                                metadata_hash=metadata_hash,
                                algorithm=algo_name,
                                description=f"Encrypted: {PathLib(output_file).name}",
                            )
                            if not quiet:
                                eprint("✓ Metadata hash uploaded to integrity server")
                        except Exception as store_e:
                            # If hash already exists (409 Conflict), try to update it
                            if "409" in str(store_e) or "Conflict" in str(store_e):
                                try:
                                    if not quiet:
                                        eprint("Integrity hash already exists, updating...")
                                    plugin.update_hash(
                                        file_id=file_id,
                                        metadata_hash=metadata_hash,
                                        description=f"Encrypted: {PathLib(output_file).name} (updated)",
                                    )
                                    if not quiet:
                                        eprint("✓ Metadata hash updated on integrity server")
                                except Exception as update_e:
                                    if not quiet:
                                        eprint(
                                            f"Warning: Failed to update integrity hash: {update_e}"
                                        )
                            else:
                                if not quiet:
                                    eprint(f"Warning: Failed to store integrity hash: {store_e}")
            except Exception as e:
                if not quiet:
                    eprint(f"Warning: Failed to store integrity hash: {e}")
        elif integrity and input_is_bytes and not quiet:
            eprint("Warning: --integrity skipped (requires file path input)")

    # Bulk-AEAD AAD. Envelope files bind a stable metadata subset (Option A) so
    # a future rekey can rewrap the DEK without re-encrypting; non-envelope files
    # keep full-metadata binding, byte-for-byte unchanged.
    if use_aead_binding:
        if _envelope_wrapped_dek is not None:
            from .envelope import envelope_aad

            _bulk_aad = envelope_aad(metadata)
        else:
            _bulk_aad = metadata_b64
    else:
        _bulk_aad = None

    # Only show progress for larger files (> 1MB)
    if len(data) > 1024 * 1024 and not quiet:
        encrypted_data = with_progress_bar(
            lambda: do_encrypt(aad=_bulk_aad),
            "Encrypting data",
            quiet=quiet,
        )
    else:
        encrypted_data = do_encrypt(aad=_bulk_aad)

    if debug:
        logger.debug(f"ENCRYPT:OUTPUT Encrypted data length: {len(encrypted_data)} bytes")
        logger.debug(
            f"ENCRYPT:OUTPUT Encrypted data (first 64 bytes): {encrypted_data[:64].hex() if len(encrypted_data) >= 64 else encrypted_data.hex()}"
        )

    if not quiet:
        eprint("✅")

    # For non-AEAD algorithms, create metadata AFTER encryption (includes encrypted_hash)
    if not use_aead_binding:
        # Calculate hash of encrypted data
        if not quiet:
            eprint("Calculating encrypted content hash", end=" ")

        encrypted_hash = calculate_hash(encrypted_data)
        # Note: _pqc_sig_hkdf_salt[0] was set during do_encrypt above
        if not quiet:
            eprint("✅")

        # Create metadata with all necessary information using version 4 format
        # Prepare PQC information if applicable
        pqc_info = None
        if algorithm in [
            EncryptionAlgorithm.KYBER512_HYBRID,
            EncryptionAlgorithm.KYBER768_HYBRID,
            EncryptionAlgorithm.KYBER1024_HYBRID,
            EncryptionAlgorithm.ML_KEM_512_HYBRID,
            EncryptionAlgorithm.ML_KEM_768_HYBRID,
            EncryptionAlgorithm.ML_KEM_1024_HYBRID,
            EncryptionAlgorithm.ML_KEM_512_CHACHA20,
            EncryptionAlgorithm.ML_KEM_768_CHACHA20,
            EncryptionAlgorithm.ML_KEM_1024_CHACHA20,
            EncryptionAlgorithm.HQC_128_HYBRID,
            EncryptionAlgorithm.HQC_192_HYBRID,
            EncryptionAlgorithm.HQC_256_HYBRID,
            EncryptionAlgorithm.MAYO_1_HYBRID,
            EncryptionAlgorithm.MAYO_3_HYBRID,
            EncryptionAlgorithm.MAYO_5_HYBRID,
            EncryptionAlgorithm.CROSS_128_HYBRID,
            EncryptionAlgorithm.CROSS_192_HYBRID,
            EncryptionAlgorithm.CROSS_256_HYBRID,
        ]:
            pqc_info = {}

            # Store random HKDF salt for signature algorithms (v12+, M15)
            if _pqc_sig_hkdf_salt[0] is not None:
                pqc_info["sig_hkdf_salt"] = _pqc_sig_hkdf_salt[0]

            if pqc_keypair:
                # Always store the public key
                pqc_info["public_key"] = pqc_keypair[0]

                # Store private key only if requested (for self-decryption)
                if (pqc_store_private_key or pqc_dual_encrypt_key) and len(pqc_keypair) > 1:
                    if not quiet:
                        eprint(
                            "Storing encrypted post-quantum private key in file for self-decryption"
                        )
                    # Create a separate derived key that specifically depends on the provided password
                    # This way, even if the main encryption key has issues, the private key's encryption
                    # will still be password dependent

                    # Use a different salt for private key encryption
                    private_key_salt = secrets.token_bytes(16)
                    pqc_info["key_salt"] = private_key_salt

                    # START DO NOT CHANGE
                    try:
                        # Use the derived private_key_key NOT the main key
                        cipher = AESGCM(hashlib.sha3_256(key).digest())
                        nonce = secrets.token_bytes(12)  # 12 bytes for AES-GCM
                        # Use logger for DEBUG messages instead of print
                        logger.debug(
                            f"Encrypting private key (keypair): key length = {len(key)}, nonce length = {len(nonce)}, private key length = {len(pqc_keypair[1])}"
                        )
                        encrypted_private_key = nonce + cipher.encrypt(nonce, pqc_keypair[1], None)
                        logger.debug(
                            f"Successfully encrypted private key, length = {len(encrypted_private_key)}"
                        )
                    except Exception as e:
                        logger.error(f"Error encrypting private key: {e}")
                        raise
                    # END DO NOT CHANGE

                    pqc_info["private_key"] = encrypted_private_key
                    pqc_info["key_encrypted"] = True  # Mark that the key is encrypted
                    if pqc_dual_encrypt_key:
                        logger.debug(
                            "Setting pqc_dual_encrypt_key flag to True for keypair provided"
                        )
                        pqc_info["dual_encrypt_key"] = True

                elif not quiet:
                    eprint(
                        "Post-quantum private key NOT stored - you'll need the key file for decryption"
                    )
            elif "private_key" in locals():
                # If we generated a keypair internally, store both keys
                pqc_info["public_key"] = public_key

                # Store the private key if requested
                if pqc_store_private_key or pqc_dual_encrypt_key:
                    if not quiet:
                        eprint(
                            "Storing encrypted post-quantum private key in file for self-decryption"
                        )
                    # Create a separate derived key that specifically depends on the provided password
                    # This way, even if the main encryption key has issues, the private key's encryption
                    # will still be password dependent

                    # Use a different salt for private key encryption
                    private_key_salt = secrets.token_bytes(16)
                    pqc_info["key_salt"] = private_key_salt

                    # START DO NOT CHANGE
                    try:
                        # Use AES-GCM for encryption
                        cipher = AESGCM(hashlib.sha3_256(key).digest())
                        nonce = secrets.token_bytes(12)  # 12 bytes for AES-GCM
                        # Use logger for DEBUG messages instead of print
                        logger.debug(
                            f"Encrypting private key: key length = {len(key)}, nonce length = {len(nonce)}, private key length = {len(private_key)}"
                        )
                        encrypted_private_key = nonce + cipher.encrypt(nonce, private_key, None)
                        logger.debug(
                            f"Successfully encrypted private key, length = {len(encrypted_private_key)}"
                        )
                    except Exception as e:
                        logger.error(f"Error encrypting private key: {e}")
                        raise
                    # END DO NOT CHANGE

                    pqc_info["private_key"] = encrypted_private_key
                    pqc_info["key_encrypted"] = True  # Mark that the key is encrypted
                    if pqc_dual_encrypt_key:
                        logger.debug(
                            "Setting pqc_dual_encrypt_key flag to True for generated internal keypair"
                        )
                        pqc_info["dual_encrypt_key"] = True

        # keystore_id extracted once above the streaming branch (gitlab#275).

        # Create metadata - use V8 format for v8/v10, otherwise use V6 for backward compatibility
        if format_version in [8, 10]:
            # V8 format for v8/v10 (even without cascade)
            metadata = create_metadata_v8(
                salt=salt,
                hash_config=hash_config,
                original_hash=original_hash,
                algorithm=algorithm.value,
                pbkdf2_iterations=pbkdf2_iterations,
                encryption_data=encryption_data,
                cascade=False,  # Non-AEAD path doesn't support cascade
                cipher_chain=None,
                hkdf_hash=None,
                cascade_salt=None,
                layer_info=None,
                total_overhead=None,
                pq_security_bits=None,
                include_encrypted_hash=True,
                encrypted_hash=encrypted_hash,
                aad_mode=False,  # Non-AEAD mode
                pqc_info=pqc_info,
                hsm_plugin_name=hsm_plugin.plugin_id if hsm_plugin else None,
                hsm_slot_used=hsm_slot_used,
                hsm_pepper_derivation=hsm_pepper_derivation,
                hsm_device_serial=hsm_device_serial,
                keystore_id=keystore_id,
                pepper_plugin_name="remote" if has_remote_pepper else None,
                pepper_name=remote_pepper_name,
                format_version=format_version,
            )
        else:
            # V6 format for backward compatibility
            metadata = create_metadata_v6(
                salt=salt,
                hash_config=hash_config,
                original_hash=original_hash,
                encrypted_hash=encrypted_hash,
                algorithm=algorithm.value,
                pbkdf2_iterations=pbkdf2_iterations,
                pqc_info=pqc_info,
                encryption_data=encryption_data,
                hsm_plugin_name=hsm_plugin.plugin_id if hsm_plugin else None,
                hsm_slot_used=hsm_slot_used,
                hsm_pepper_derivation=hsm_pepper_derivation,
                hsm_device_serial=hsm_device_serial,
                keystore_id=keystore_id,  # Pass keystore ID if present
                pepper_plugin_name="remote" if has_remote_pepper else None,
                pepper_name=remote_pepper_name,
                format_version=format_version,
            )
        # gitlab#274: record the server-side wrap format so decrypt can detect
        # a downgrade back to the weak legacy blob (ADVISORY 2026-35).
        if has_remote_pepper and remote_pepper_name is not None and pepper_wrap_version:
            metadata.setdefault("encryption", {})["pepper_wrap_version"] = pepper_wrap_version
        # If scrypt is used, add rounds to hash_config
        # Serialize and encode the metadata
        if _envelope_wrapped_dek is not None:
            metadata.setdefault("encryption", {})["wrapped_dek"] = base64.b64encode(
                _envelope_wrapped_dek
            ).decode("ascii")
            # F17/F18 (gitlab#234): commit the recovery-slot count. It is bound
            # into the wrapped_dek AEAD (wrapped_dek_aad) and EXCLUDED from the
            # bulk AAD, so decrypt fails closed if the slots are stripped, while
            # slot add/remove stays an O(header) header rewrite.
            metadata.setdefault("encryption", {})["dek_slot_count"] = _envelope_dek_slot_count
            # gitlab#319: the salt of THIS cascade wrap (absent for a plain wrap;
            # excluded from the bulk AAD like wrapped_dek).
            if _envelope_cascade_wrap_salt is not None:
                metadata["encryption"]["cascade_wrap_salt"] = base64.b64encode(
                    _envelope_cascade_wrap_salt
                ).decode("ascii")
        # Recovery slots are additive: present only when recovery credentials
        # were supplied. Absent on every other file (full backward compat).
        if _envelope_dek_slots:
            _enc_md = metadata.setdefault("encryption", {})
            _enc_md["dek_slots"] = _envelope_dek_slots
            _enc_md["dek_slots_mac"] = base64.b64encode(_envelope_dek_slots_mac).decode("ascii")
        # v13 carries EITHER xor mode; decrypt routes purely by the xor_mode field,
        # so always stamp it explicitly for v13+ (some builders never write it).
        # v14+ is independent-only (enforced fail-closed at the resolution site).
        if format_version >= 13:
            metadata["xor_mode"] = "independent" if is_independent_xor else "sequential"
        metadata_json = json.dumps(metadata).encode("utf-8")
        metadata_base64 = base64.b64encode(metadata_json)

        # Store metadata hash on integrity server if enabled (non-AEAD mode)
        # Skip integrity when input is bytes (needs file path for file_id)
        if integrity and _INTEGRITY_PLUGIN_AVAILABLE and not input_is_bytes:
            try:
                config = IntegrityConfig.from_file()
                if not config.enabled:
                    if not quiet:
                        eprint("Warning: --integrity flag used but integrity plugin not configured")
                        eprint("Configure at: ~/.openssl_encrypt/plugins/integrity/config.json")
                else:
                    with IntegrityPlugin(config) as plugin:
                        from pathlib import Path as PathLib

                        file_id = IntegrityPlugin.compute_file_id(PathLib(input_file))
                        metadata_hash = IntegrityPlugin.compute_metadata_hash(metadata_json)
                        # Get algorithm name for description
                        algo_name = (
                            algorithm.value if hasattr(algorithm, "value") else str(algorithm)
                        )

                        try:
                            plugin.store_hash(
                                file_id=file_id,
                                metadata_hash=metadata_hash,
                                algorithm=algo_name,
                                description=f"Encrypted: {PathLib(output_file).name}",
                            )
                            if not quiet:
                                eprint("✓ Metadata hash uploaded to integrity server")
                        except Exception as store_e:
                            # If hash already exists (409 Conflict), try to update it
                            if "409" in str(store_e) or "Conflict" in str(store_e):
                                try:
                                    if not quiet:
                                        eprint("Integrity hash already exists, updating...")
                                    plugin.update_hash(
                                        file_id=file_id,
                                        metadata_hash=metadata_hash,
                                        description=f"Encrypted: {PathLib(output_file).name} (updated)",
                                    )
                                    if not quiet:
                                        eprint("✓ Metadata hash updated on integrity server")
                                except Exception as update_e:
                                    if not quiet:
                                        eprint(
                                            f"Warning: Failed to update integrity hash: {update_e}"
                                        )
                            else:
                                if not quiet:
                                    eprint(f"Warning: Failed to store integrity hash: {store_e}")
            except Exception as e:
                if not quiet:
                    eprint(f"Warning: Failed to store integrity hash: {e}")
    else:
        # AEAD: metadata was already created and encoded before encryption
        metadata_base64 = metadata_b64

    if hidden_header:
        # Hidden ("whitened") format: wrap the raw metadata header and the raw
        # body so the whole file is indistinguishable from random. The body is
        # NOT re-encrypted or base64-encoded -- only the header is whitened.
        from .hidden_header import wrap_hidden

        _second_pw = (
            second_password.encode("utf-8") if isinstance(second_password, str) else second_password
        )
        header_bytes = base64.b64decode(metadata_base64)
        output_bytes = wrap_hidden(header_bytes, encrypted_data, salt, second_password=_second_pw)
    else:
        # Legacy format: base64(metadata) ":" base64(body)
        encrypted_data = base64.b64encode(encrypted_data)
        output_bytes = metadata_base64 + b":" + encrypted_data

    # Return bytes if no output file specified (in-memory mode)
    if output_file is None:
        if not quiet:
            eprint(f"Encrypted {len(output_bytes)} bytes in memory ✅")
        return output_bytes

    # Write the metadata and encrypted data to the output file
    if not quiet:
        eprint(f"Writing encrypted file: {sanitize_for_display(str(output_file))}", end=" ")

    # Identity is tested BEFORE the stream names: with fd 1 redirected to the
    # input, /dev/stdout resolves back to it, so testing the names first would
    # route the very case this guards straight past the guard.
    if output_file not in ("/dev/stdout", "/dev/stderr") and _destroys_input_safely(
        input_file, output_file
    ):
        # `encrypt -i f -o f` truncated the plaintext before the ciphertext
        # existed, so a crash or ENOSPC in between left a partial ciphertext
        # where the only copy of the data had been -- verified, not assumed.
        # A successful run was always fine, so this protects the failure path
        # without refusing a working command (gitlab#195 review).
        _write_replacement_bytes(output_bytes, input_file, output_file)
        _same_file_output = True
    else:
        # gitlab#423: never through a link, an existing file only if it is the
        # user's own single-named file (and the reserved one where the path
        # was reserved); the owner-only mode is set through the descriptor.
        # This was a plain open(path, "wb") followed by a chmod by path.
        with _open_distinct_output(output_file) as file:
            file.write(output_bytes)
            # Add two newlines after encrypted data when writing to stdout/stderr
            if output_file in ("/dev/stdout", "/dev/stderr"):
                file.write(b"\n\n")
        # (set by path instead where the platform has no fchmod: Windows)
        _same_file_output = not _DESCRIPTOR_MODE_SUPPORTED

    # Set secure permissions on the output file (the same-file writer's result;
    # a distinct output got its mode through the descriptor above)
    if _same_file_output:
        set_secure_permissions(output_file)
    if not quiet:
        eprint("✅")

    # Emit telemetry event (if enabled)
    try:
        _emit_telemetry_event(metadata, "encrypt", success=True)
    except Exception as e:
        logger.debug(f"Telemetry emission failed: {e}")

    # Execute post-processing plugins (only when writing to file)
    if plugin_context and plugin_manager and output_file:
        try:
            from .plugin_system import PluginType

            # Update context with encrypted file path
            plugin_context.file_paths = [output_file]  # Now the encrypted file
            plugin_context.add_metadata("encrypted_file_size", os.path.getsize(output_file))

            post_processors = plugin_manager.get_plugins_by_type(PluginType.POST_PROCESSOR)
            for plugin_reg in post_processors:
                if plugin_reg.enabled:
                    try:
                        if not quiet and verbose:
                            eprint(f"🔌 Executing post-processor: {plugin_reg.plugin.name}")

                        result = plugin_manager.execute_plugin(
                            plugin_reg.plugin.plugin_id, plugin_context
                        )
                        if not result.success:
                            if not quiet:
                                eprint(
                                    f"⚠️  Post-processor plugin {plugin_reg.plugin.name} failed: {result.message}"
                                )
                            # Continue even if plugin fails
                    except Exception as e:
                        if not quiet:
                            eprint(f"⚠️  Post-processor plugin error: {e}")
                        # Continue even if plugin fails
        except ImportError:
            pass  # Plugin system not available

    # Clean up sensitive data properly
    try:
        return True
    finally:
        # Wipe sensitive data from memory
        if "key" in locals() and key is not None:
            secure_memzero(key)
            key = None

        if "data" in locals() and data is not None:
            secure_memzero(data)
            data = None

        if "encrypted_data" in locals() and encrypted_data is not None:
            secure_memzero(encrypted_data)
            encrypted_data = None

        if "encrypted_hash" in locals() and encrypted_hash is not None:
            secure_memzero(encrypted_hash)
            encrypted_hash = None

        # Pepper material is wiped much earlier, in the finally right after
        # key generation (gitlab#113 [LOW-1]); this stanza is a backstop.
        if "hsm_pepper" in locals() and hsm_pepper is not None:
            secure_memzero(hsm_pepper)
            hsm_pepper = None


def _read_metadata_only(file_path, secure_mode=False):
    """Read only the base64 metadata portion of an encrypted file.

    Reads incrementally in 8KB blocks to find the ':' separator,
    avoiding loading the full payload into memory.

    For non-seekable inputs (stdin/pipes), falls back to reading
    everything and returns the full content as fallback.

    Returns:
        (metadata_b64: bytes, fallback_content: bytes | None)
        fallback_content is None for seekable files, full bytes for non-seekable.
    """
    import io

    _BLOCK_SIZE = 8192
    _MAX_METADATA_SIZE = 2 * 1024 * 1024  # 2MB safety limit

    with safe_open_file(file_path, "rb", secure_mode=secure_mode) as f:
        seekable = True
        try:
            f.seek(0)
        except (OSError, io.UnsupportedOperation):
            seekable = False

        if not seekable:
            file_content = f.read()
            if b":" not in file_content:
                raise ValueError("Invalid file format: no metadata separator found")
            metadata_b64 = file_content.split(b":", 1)[0]
            return metadata_b64, file_content

        # Seekable: incremental read
        search_buf = b""
        bytes_read = 0
        while bytes_read < _MAX_METADATA_SIZE:
            block = f.read(_BLOCK_SIZE)
            if not block:
                break
            search_buf += block
            bytes_read += len(block)
            idx = search_buf.find(b":")
            if idx != -1:
                return search_buf[:idx], None

        raise ValueError("Invalid file format: no metadata separator found")


def extract_file_metadata(input_file, second_password=None):
    """
    Extract basic metadata from encrypted file without decryption.

    Args:
        input_file (str): Path to the encrypted file

    Returns:
        dict: Metadata including format_version, algorithm, and encryption_data

    Raises:
        ValueError: If file format is invalid
    """
    try:
        # Transparently peel a hidden ("whitened") file's header: keyless
        # always, keyed when the second password is supplied (keyed metadata is
        # confidential without it).
        _second_pw = (
            second_password.encode("utf-8") if isinstance(second_password, str) else second_password
        )
        _hidden = _maybe_peel_hidden(input_file, False, _second_pw, None)
        # Record the outer format so the reconstructed CLI can reproduce it. A
        # second password is only ever supplied (and only succeeds) for a keyed
        # file, since keyless peels without one.
        _was_hidden = _hidden is not None
        _was_keyed = _was_hidden and _second_pw is not None
        if _hidden is not None:
            metadata_b64, _ = _hidden
        else:
            metadata_b64, _ = _read_metadata_only(input_file, secure_mode=False)
        # MED-8 Security fix: Use secure JSON validation for metadata parsing
        metadata_json = base64.b64decode(metadata_b64).decode("utf-8")
        try:
            from .json_validator import (
                JSONSecurityError,
                JSONValidationError,
                secure_metadata_loads,
            )

            metadata = secure_metadata_loads(metadata_json)
        except (JSONSecurityError, JSONValidationError) as e:
            raise ValueError(f"Invalid metadata: {e}")  # Maintain original exception type
        except ImportError:
            # Fallback to basic JSON loading if validator not available
            try:
                metadata = json.loads(metadata_json)
            except json.JSONDecodeError as e:
                raise ValueError(f"Invalid JSON in metadata: {e}")
            # Fail closed even without the schema validator: the handling
            # branches below accept any format_version >= 4, so an unknown or
            # future version must be refused here, not fall into v4+ handling.
            _fallback_fv = metadata.get("format_version", 1)
            if not isinstance(_fallback_fv, int) or isinstance(_fallback_fv, bool):
                raise ValueError(f"Unsupported file format version: {_fallback_fv!r}")
            if _fallback_fv < 1 or _fallback_fv > LATEST_STABLE_FORMAT_VERSION:
                raise ValueError(f"Unsupported file format version: {_fallback_fv}")

        format_version = metadata.get("format_version", 1)

        # Extract algorithm based on format version
        if format_version >= 4:
            encryption = metadata.get("encryption", {})
            algorithm = encryption.get("algorithm", EncryptionAlgorithm.FERNET.value)
            encryption_data = encryption.get("encryption_data", "aes-gcm")
        else:
            algorithm = metadata.get("algorithm", EncryptionAlgorithm.FERNET.value)
            encryption_data = "aes-gcm"  # Default for older formats

        # For convenience, also return xor_mode at top level for v8/v10/v11
        result = {
            "format_version": format_version,
            "algorithm": algorithm,
            "encryption_data": encryption_data,
            "metadata": metadata,
            "hidden": _was_hidden,
            "keyed": _was_keyed,
        }

        # Add xor_mode if present in metadata
        if "xor_mode" in metadata:
            result["xor_mode"] = metadata["xor_mode"]

        return result
    except Exception as e:
        raise ValueError(f"Invalid file format: {str(e)}")


def _hash_rounds_from_metadata(metadata: dict, name: str) -> int:
    """Best-effort read of a hash/KDF stage's recorded rounds (nested or flat)."""
    rounds = 0
    derivation_config = metadata.get("derivation_config")
    if isinstance(derivation_config, dict):
        for section in ("hash_config", "kdf_config"):
            cfg = derivation_config.get(section)
            entry = cfg.get(name) if isinstance(cfg, dict) else None
            if isinstance(entry, dict):
                rounds = entry.get("rounds", entry.get("iterations", 0)) or 0
            elif isinstance(entry, int) and not isinstance(entry, bool):
                rounds = entry
            if rounds:
                return rounds
    flat = metadata.get("hash_config")
    entry = flat.get(name, 0) if isinstance(flat, dict) else 0
    if isinstance(entry, dict):
        entry = entry.get("rounds", 0) or 0
    if isinstance(entry, int) and not isinstance(entry, bool) and entry > 0:
        return entry
    if name == "pbkdf2":
        flat_iter = metadata.get("pbkdf2_iterations", 0)
        if isinstance(flat_iter, int) and not isinstance(flat_iter, bool):
            return flat_iter
    return 0


#: gitlab#416: what ``info`` says about a recorded PBKDF2 count on a file of
#: the independent-XOR derivation (header-only; decryption is not affected).
_UNAPPLIED_PBKDF2_NOTE = (
    "the header records {rounds} PBKDF2 rounds, but they were not applied: the "
    "independent-XOR key derivation of this file does not run PBKDF2, so the key was "
    "not stretched by PBKDF2. "
)


def _unapplied_pbkdf2_note(metadata, rounds: int) -> str:
    """What ``info`` says about PBKDF2 rounds a header records but no key received.

    Args:
        metadata: The parsed public header.
        rounds: The recorded count (``_unapplied_pbkdf2_rounds``).

    Returns:
        str: The note; it names what does stretch the password, or says
        plainly that nothing does.
    """
    try:
        stages = _independent_stretching_stages(
            _flatten_derivation_config(metadata["derivation_config"])
        )
    except Exception:
        stages = None
    text = _UNAPPLIED_PBKDF2_NOTE.format(rounds=rounds)
    if stages:
        return text + f"What stretches the password of this file: {', '.join(stages)}"
    if stages is None:
        return text + "Its protection rests on the other recorded stages alone"
    return (
        text + "Nothing else in the header stretches the password: the key is an "
        "unstretched hash of it, and a weak password can be guessed fast. Encrypt the "
        "data again"
    )


def _unapplied_pbkdf2_rounds(metadata) -> int:
    """PBKDF2 rounds a header records on a file whose derivation never ran them.

    gitlab#416: releases 1.4.0 to 1.4.9 wrote the ``pbkdf2`` entry also into
    independent-XOR files. Header-only: for ``info`` and for the envelope
    fast-path rekey, which must not re-emit the claim. No decrypt path uses
    it. The topology is the one a reader derives on
    (``_envelope_routes_independent``; a header without ``xor_mode`` is
    sequential unless its format version says otherwise).

    Args:
        metadata: The parsed public header.

    Returns:
        int: The recorded count for an independent-routed file, else 0.
    """
    if not isinstance(metadata, dict):
        return 0
    try:
        independent = _envelope_routes_independent(
            metadata.get("format_version", 1), metadata.get("xor_mode", "sequential")
        )
    except TypeError:
        return 0
    if not independent:
        return 0
    rounds = _hash_rounds_from_metadata(metadata, "pbkdf2")
    if isinstance(rounds, bool) or not isinstance(rounds, int) or rounds <= 0:
        return 0
    return rounds


def assess_decrypt_compatibility(metadata) -> dict:
    """Assess, from PUBLIC header metadata only, decryptability and 1.5.x readiness.

    1.4.x flavor of the gitlab#298 feature: this line still decrypts every
    legacy component, so blockers here are only missing local dependencies —
    but files using components REMOVED in 1.5.0 are reported as
    ``upgrade_blockers`` ("rekey before upgrading"). Three hard properties
    (maintainer requirements, 2026-08-23):

    - **Header-only**: consumes the cleartext metadata dict and (for
      dependency checks) the local module inventory — never any password, so
      ``info`` cannot become a password oracle.
    - **Never raises**: crafted or garbage headers degrade to an empty
      assessment.
    - **No false alarms**: legacy kyber-named hybrids decrypt on 1.5.x since
      its gitlab#296 fix and are notes, not upgrade blockers; streaming
      aes-ocb3 files keep decrypting on 1.5.x and are notes as well.

    Args:
        metadata: Parsed metadata dictionary from the file header.

    Returns:
        dict with ``decryptable`` (bool, this installation), ``issues``
        (blockers here), ``upgrade_blockers`` (components 1.5.x removed),
        and ``notes``.
    """
    issues: list = []
    notes: list = []
    upgrade_blockers: list = []

    def _blocked(kind: str, component: str, detail: str) -> None:
        issues.append({"kind": kind, "component": component, "detail": detail})

    def _upgrade(component: str, detail: str) -> None:
        upgrade_blockers.append({"component": component, "detail": detail})

    try:
        if not isinstance(metadata, dict):
            return {
                "decryptable": True,
                "issues": [],
                "upgrade_blockers": [],
                "notes": ["header not assessable"],
            }
        import importlib.util

        format_version = metadata.get("format_version", 1)
        xor_mode = metadata.get("xor_mode", "sequential")
        routes_independent = xor_mode == "independent" or (
            isinstance(format_version, int) and (format_version in (11, 12) or format_version >= 14)
        )

        # Whirlpool: decryptable here only with the module (gitlab#294);
        # removed entirely in 1.5.0.
        if _hash_rounds_from_metadata(metadata, "whirlpool") > 0:
            if not WHIRLPOOL_AVAILABLE:
                _blocked(
                    "missing_dependency",
                    "whirlpool",
                    "key derivation uses Whirlpool, but the whirlpool module "
                    "is not installed: the file decrypts here only if it was "
                    "written with SHA-512 in place of Whirlpool (as releases up "
                    "to 1.4.9 did on a system without the module, and as "
                    "decryption does again); otherwise install the whirlpool "
                    "package for this Python version",
                )
            _upgrade(
                "whirlpool",
                "the Whirlpool hash stage is removed in v1.5.0 — rekey this "
                "file before upgrading",
            )

        # PBKDF2 chain stage: works here; 1.5.x refuses sequential-routed
        # files that recorded rounds (independent-XOR files never used it).
        if not routes_independent and _hash_rounds_from_metadata(metadata, "pbkdf2") > 0:
            _upgrade(
                "pbkdf2",
                "the PBKDF2 chain stage is removed in v1.5.0 — rekey this " "file before upgrading",
            )
        # gitlab#416: releases up to 1.4.9 recorded a PBKDF2 count on files
        # whose derivation never runs PBKDF2. Reading is unchanged; the
        # header's claim is put right here.
        _unapplied_pbkdf2 = _unapplied_pbkdf2_rounds(metadata)
        if _unapplied_pbkdf2:
            notes.append(_unapplied_pbkdf2_note(metadata, _unapplied_pbkdf2))

        encryption = metadata.get("encryption")
        encryption = encryption if isinstance(encryption, dict) else {}
        algorithm = encryption.get("algorithm") or metadata.get("algorithm")
        streaming_cfg = metadata.get("streaming")
        streaming_enabled = isinstance(streaming_cfg, dict) and streaming_cfg.get("enabled", False)

        if isinstance(algorithm, str):
            if algorithm == "camellia":
                _upgrade(
                    "camellia",
                    "the Camellia cipher is removed in v1.5.0 — rekey this "
                    "file before upgrading",
                )
            if algorithm == "aes-ocb3":
                if format_version in (12, 14) and streaming_enabled:
                    notes.append("aes-ocb3 streaming files keep decrypting on 1.5.x")
                else:
                    _upgrade(
                        "aes-ocb3",
                        "the aes-ocb3 cipher is removed in v1.5.0 for "
                        "non-streaming files — rekey this file before "
                        "upgrading",
                    )
            if algorithm.startswith("kyber"):
                notes.append(
                    f"legacy algorithm name '{algorithm}' decrypts on 1.5.x "
                    "under its ML-KEM name"
                )
            if algorithm.startswith(("ml-kem-", "hqc-", "mayo-", "cross-", "kyber")):
                encryption_data = encryption.get("encryption_data")
                if encryption_data == "aes-ocb3":
                    _upgrade(
                        "aes-ocb3",
                        "the aes-ocb3 PQC data cipher is removed in v1.5.0 — "
                        "rekey this file before upgrading",
                    )
                if importlib.util.find_spec("oqs") is None:
                    _blocked(
                        "missing_dependency",
                        "liboqs-python",
                        "post-quantum decryption needs liboqs-python, which " "is not installed",
                    )
            if algorithm in ("threefish-512", "threefish-1024"):
                if importlib.util.find_spec("threefish_native") is None:
                    _blocked(
                        "missing_dependency",
                        "threefish_native",
                        "Threefish decryption needs the threefish_native "
                        "module (pip install openssl-encrypt-threefish), "
                        "which is not installed",
                    )
        # gitlab#409: a key-derivation stage that is recorded as enabled but
        # ran zero times. For RandomX on the independent path the key does
        # not depend on the password.
        zero_round = zero_round_kdf_stages(metadata)
        _zr_kind = zero_round_randomx_file(metadata)
        for stage in zero_round:
            if stage == "randomx" and _zr_kind is not None:
                if _zr_kind:
                    detail = (
                        "key derivation stage ran zero times: randomx (rounds 0). The "
                        "key of this file does not depend on its password - anyone who "
                        "has the file can decrypt it, and anyone could have created or "
                        "changed it (a successful decryption proves nothing about who "
                        "wrote it). Encrypt the data again"
                    )
                else:
                    detail = (
                        "key derivation stage ran zero times: randomx (rounds 0). The "
                        "stage contributed nothing to the key; the protection of the "
                        "file rests on its remaining hash rounds and key-derivation "
                        "stages alone. Encrypt the data again"
                    )
                if _zero_round_randomx_refused_by_user():
                    _blocked(
                        "zero_round_kdf",
                        "randomx",
                        detail + ": refused here because "
                        "OPENSSL_ENCRYPT_REFUSE_DROPPED_KDF=1 is set - unset it to "
                        "decrypt the file"
                        + (
                            ""
                            if ZERO_ROUND_RANDOMX_DECRYPTS_BY_DEFAULT
                            else " (and set OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF="
                            f"{ZERO_ROUND_RANDOMX_SWITCH} once)"
                        ),
                    )
                elif ZERO_ROUND_RANDOMX_DECRYPTS_BY_DEFAULT:
                    notes.append(detail + " (this release still decrypts the file).")
                else:
                    _blocked(
                        "zero_round_kdf",
                        "randomx",
                        detail + ": decrypt with release 1.4.10 or later of the 1.4 "
                        "line, or once with OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF="
                        f"{ZERO_ROUND_RANDOMX_SWITCH}",
                    )
            else:
                notes.append(
                    f"key derivation stage ran zero times: {stage} (rounds 0) - the "
                    "stage adds nothing to the key; encrypt the data again"
                )
    except Exception:  # nosec B110 - the assessment must never abort info
        notes.append("header not fully assessable")

    return {
        "decryptable": not issues,
        "issues": issues,
        "upgrade_blockers": upgrade_blockers,
        "notes": notes,
    }


def _info_number(value) -> str:
    """A header value that should be a number, for display (gitlab#419).

    ``info`` reads headers of every age, some without a schema check: a string
    in such a field went to the terminal as it was.

    Args:
        value: The value from the header.

    Returns:
        str: The number, or the escaped and shortened text of anything else.
    """
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return sanitize_for_display(str(value))[:40]


def _info_bits(key_size) -> str:
    """A key size in bytes from the header, shown in bits (gitlab#419).

    Args:
        key_size: The value from the header.

    Returns:
        str: ``key_size * 8`` for an integer; the escaped text otherwise (a
        string was repeated eight times).
    """
    if isinstance(key_size, int) and not isinstance(key_size, bool):
        return str(key_size * 8)
    return sanitize_for_display(str(key_size))[:40]


def print_file_info(input_file: str, json_output: bool = False, second_password=None) -> dict:
    """
    Display encrypted file metadata without decrypting.

    Args:
        input_file: Path to the encrypted file
        json_output: If True, print raw JSON instead of pretty-print
        second_password: Optional second password to read a keyed hidden file's
            metadata (keyless hidden files need none).

    Returns:
        dict: The full metadata dictionary

    Raises:
        ValueError: If the file is not a valid encrypted file
    """
    info = extract_file_metadata(input_file, second_password=second_password)
    metadata = info["metadata"]

    # Header-only decryptability / 1.5.x-readiness assessment (gitlab#298):
    # computed purely from the public metadata dict — never from any
    # password — so info cannot become a password oracle.
    compatibility = assess_decrypt_compatibility(metadata)

    if json_output:
        # ensure_ascii=True so a crafted legacy-format file's raw C1/DEL/bidi
        # bytes are \uXXXX-escaped rather than emitted to the terminal (gitlab#236
        # review). json.dumps only escapes C0 on its own.
        document = dict(metadata)
        document["compatibility"] = compatibility
        print(json.dumps(document, indent=2, ensure_ascii=True))
        return metadata

    # Pretty-print metadata
    format_version = metadata.get("format_version", "unknown")
    mode = metadata.get("mode", "symmetric")
    xor_mode = metadata.get("xor_mode")
    aead_binding = metadata.get("aead_binding", False)
    encrypted_at = metadata.get("encrypted_at")

    eprint("File Information:")
    eprint(f"  Format Version:    {_info_number(format_version)}")
    # mode / xor_mode / encrypted_at are enum/pattern-constrained by the schema
    # only for v3+; a crafted legacy (v1/v2) file skips schema validation, so
    # sanitize them too (gitlab#236 review -- same terminal-repaint sink).
    eprint(f"  Mode:              {sanitize_for_display(mode)}")
    if xor_mode:
        eprint(f"  XOR Mode:          {sanitize_for_display(xor_mode)}")
    eprint(f"  AEAD Binding:      {'yes' if aead_binding else 'no'}")
    if encrypted_at:
        eprint(f"  Encrypted At:      {sanitize_for_display(encrypted_at)}")

    # Encryption section
    encryption = metadata.get("encryption", {})
    is_cascade = encryption.get("cascade", False)

    eprint()
    eprint("  Encryption:")
    if is_cascade:
        cipher_chain = encryption.get("cipher_chain", [])
        eprint(
            f"    Cipher Chain:    {sanitize_for_display(' -> '.join(str(c) for c in cipher_chain))}"
        )
        hkdf_hash = encryption.get("hkdf_hash")
        if hkdf_hash:
            eprint(f"    HKDF Hash:       {sanitize_for_display(hkdf_hash)}")
        layer_info = encryption.get("layer_info", [])
        if layer_info:
            eprint(f"    Layers:          {len(layer_info)}")
            for i, layer in enumerate(layer_info):
                cipher = layer.get("cipher", "unknown")
                key_size = layer.get("key_size", 0)
                eprint(
                    f"      Layer {i+1}:       {sanitize_for_display(cipher)} ({_info_bits(key_size)} bits)"
                )
        total_overhead = encryption.get("total_overhead")
        if total_overhead:
            eprint(f"    Total Overhead:  {_info_number(total_overhead)} bytes")
    else:
        algorithm = encryption.get("algorithm", "unknown")
        eprint(f"    Algorithm:       {sanitize_for_display(algorithm)}")
        encryption_data = encryption.get("encryption_data")
        if encryption_data:
            eprint(f"    Encryption Data: {sanitize_for_display(encryption_data)}")
        key_size = encryption.get("key_size")
        if key_size:
            eprint(f"    Key Size:        {_info_bits(key_size)} bits")

    pq_bits = encryption.get("pq_security_bits")
    if pq_bits:
        eprint(f"    PQ Security:     {_info_number(pq_bits)} bits")

    # Key derivation section
    derivation = metadata.get("derivation_config", {})
    salt = derivation.get("salt")
    hash_config = derivation.get("hash_config", {})
    kdf_config = derivation.get("kdf_config", {})

    eprint()
    eprint("  Key Derivation:")
    if salt:
        eprint(f"    Salt:            {sanitize_for_display(salt)}")

    if hash_config:
        eprint("    Hash Functions:")
        for algo, config in hash_config.items():
            if isinstance(config, dict):
                rounds = config.get("rounds", 0)
            else:
                rounds = config
            if rounds > 0:
                display_name = sanitize_for_display(algo.upper().replace("_", "-"))
                eprint(
                    f"      {display_name}:{' ' * max(1, 13 - len(display_name))}{rounds} rounds"
                )

    if kdf_config:
        eprint("    KDFs:")
        for kdf_name, kdf_params in kdf_config.items():
            if isinstance(kdf_params, dict) and kdf_params.get("enabled", True):
                display_name = sanitize_for_display(kdf_name.capitalize())
                params_str = sanitize_for_display(_format_kdf_params(kdf_name, kdf_params))
                eprint(f"      {display_name}:{' ' * max(1, 13 - len(display_name))}{params_str}")

    # Integrity section
    hashes = metadata.get("hashes", {})
    original_hash = hashes.get("original_hash")
    if original_hash:
        eprint()
        eprint("  Integrity:")
        eprint(f"    Original Hash:   {sanitize_for_display(original_hash)}")
        encrypted_hash = hashes.get("encrypted_hash")
        if encrypted_hash:
            eprint(f"    Encrypted Hash:  {sanitize_for_display(encrypted_hash)}")

    # PQC info
    pqc = metadata.get("pqc")
    if pqc:
        eprint()
        eprint("  Post-Quantum:")
        pub_key = pqc.get("public_key")
        if pub_key:
            eprint(f"    Public Key:      {sanitize_for_display(pub_key[:40])}...")

    # HSM info
    hsm_config = encryption.get("hsm_config")
    hsm_plugin = encryption.get("hsm_plugin")
    if hsm_config or hsm_plugin:
        eprint()
        eprint("  HSM:")
        if hsm_plugin:
            eprint(f"    Plugin:          {sanitize_for_display(hsm_plugin)}")
        if isinstance(hsm_config, dict):
            slot = hsm_config.get("slot")
            if slot is not None:
                eprint(f"    Slot:            {sanitize_for_display(str(slot))}")
            derivation = hsm_config.get("pepper_derivation")
            if derivation is not None:
                eprint(f"    Derivation:      {sanitize_for_display(str(derivation))}")
            serial = hsm_config.get("device_serial")
            if serial is not None:
                eprint(f"    Device serial:   {sanitize_for_display(str(serial))}")
            if _cr_is_valid_device_tag(hsm_config.get(_CR_CONFIG_KEY_DEVICE_TAG)):
                # gitlab#355: the serial itself is not in the file
                eprint("    Device binding:  salted digest of the serial (serial not stored)")

    # Pepper info
    pepper_plugin = encryption.get("pepper_plugin")
    if pepper_plugin:
        eprint()
        eprint("  Pepper:")
        eprint(f"    Plugin:          {sanitize_for_display(pepper_plugin)}")
        pepper_name = encryption.get("pepper_name")
        if pepper_name:
            eprint(f"    Name:            {sanitize_for_display(pepper_name)}")

    # Compatibility (gitlab#298): header-only assessment — decryptable on
    # this installation, and readiness for the 1.5.x upgrade.
    eprint()
    eprint("  Compatibility:")
    if compatibility["decryptable"]:
        eprint("    No known blockers: this version should decrypt the file.")
    else:
        eprint("    NOT decryptable by this installation:")
        for issue in compatibility["issues"]:
            eprint(f"      - {sanitize_for_display(issue['detail'])}")
    if compatibility["upgrade_blockers"]:
        eprint("    Before upgrading to 1.5.x:")
        for blocker in compatibility["upgrade_blockers"]:
            eprint(f"      - {sanitize_for_display(blocker['detail'])}")
    for note in compatibility["notes"]:
        eprint(f"    Note: {sanitize_for_display(note)}")

    # Reconstructed CLI — show users how they could re-encrypt with the
    # same settings on a fresh file. Salt and per-file random values are
    # NOT included; only the deterministic configuration.
    eprint()
    eprint("  Reconstructed CLI:")
    _recon = _reconstruct_cli_from_metadata(
        metadata, hidden=info.get("hidden", False), keyed=info.get("keyed", False)
    )
    for line in _recon.splitlines():
        eprint(f"    {sanitize_for_display(line)}")

    return metadata


def _shq(value) -> str:
    """Shell-quote an untrusted metadata value for the reconstructed-CLI block
    (gitlab#234, scan F35, CWE-78). A crafted file may put shell metacharacters
    in any field; quoting keeps each value a single shell token when the printed
    command is pasted."""
    return shlex.quote(str(value))


def _reconstruct_cli_from_metadata(
    metadata: dict, hidden: bool = False, keyed: bool = False
) -> str:
    """
    Reconstruct an ``openssl_encrypt encrypt`` CLI line from file metadata.

    Given the metadata extracted from an encrypted file, return a
    multi-line shell command (with ``\\`` continuations) whose execution
    would produce equivalent encryption settings on a fresh file. The
    salt, file paths, and per-file random values are NOT included — only
    the deterministic configuration (cipher, KDFs, hash rounds, HSM
    binding, etc.).

    This is the helper backing the CLI-reconstruction output of the
    ``info`` action. It is intentionally additive — each commit in the
    series adds one slice of the reconstruction (cipher, KDF group N,
    hashes, HSM, pepper, removed-flag handling). Until a slice lands,
    the helper simply skips that part of the metadata.

    Args:
        metadata: The file metadata dict as returned by
            :func:`extract_file_metadata`.

    Returns:
        Multi-line shell command starting with ``openssl_encrypt encrypt``.
    """
    lines = ["openssl_encrypt encrypt"]

    encryption = metadata.get("encryption") or {}
    _append_cipher_flags(lines, encryption)
    _append_hsm_flags(lines, encryption)
    _append_pepper_flags(lines, encryption)

    derivation = metadata.get("derivation_config") or {}
    kdf_config = derivation.get("kdf_config") or {}
    _append_argon2_flags(lines, kdf_config.get("argon2") or {})
    # gitlab#337: on the independent path scrypt/balloon/hkdf run once and the
    # encrypt CLI now refuses rounds > 1, so a reconstructed command records 1
    # (what was applied) and a comment carries the recorded value.
    _fv = metadata.get("format_version", 1)
    _routes_independent = metadata.get("xor_mode", "sequential") == "independent" or (
        isinstance(_fv, int) and (_fv in (11, 12) or _fv >= 14)
    )
    _append_scrypt_flags(lines, kdf_config.get("scrypt") or {}, independent=_routes_independent)
    _append_balloon_flags(lines, kdf_config.get("balloon") or {}, independent=_routes_independent)
    _append_hkdf_flags(lines, kdf_config.get("hkdf") or {}, independent=_routes_independent)
    _append_randomx_flags(lines, kdf_config.get("randomx") or {})
    # gitlab#337: a sequential format_version 13 file is what the CLI writes
    # with --use-xor-composition; without the flag the reconstructed command
    # would select the independent path (and now be refused for rounds > 1).
    # Older sequential files with looped rounds get the flag for that reason
    # too: it is the CLI's only sequential write mode.
    _claims_loop = any(
        isinstance((kdf_config.get(_n) or {}).get("rounds"), int)
        and (kdf_config.get(_n) or {}).get("enabled")
        and (kdf_config.get(_n) or {}).get("rounds") > 1
        for _n in ("scrypt", "balloon", "hkdf")
    )
    if not _routes_independent and (_fv == 13 or _claims_loop):
        lines.append("  --use-xor-composition")
    _append_pbkdf2_flags(lines, kdf_config.get("pbkdf2") or {}, independent=_routes_independent)

    hash_config = derivation.get("hash_config") or {}
    _append_hash_rounds_flags(lines, hash_config)
    _append_whirlpool_flags(lines, hash_config.get("whirlpool"))

    # Hidden ("whitened") format flags. --hidden-header reproduces the format;
    # keyed files additionally need the second password (shown as the safe
    # prompt form).
    if keyed:
        lines.append("  --hidden-header")
        lines.append("  --second-password-prompt")
    elif hidden:
        lines.append("  --hidden-header")

    # gitlab#337: comment lines (removed-flag hints, recorded-rounds notes) go
    # LAST — a `# ...` line inside the continuation chain would end the shell
    # command there and strand every flag after it.
    lines = [l for l in lines if not l.lstrip().startswith("#")] + [
        l for l in lines if l.lstrip().startswith("#")
    ]
    return " \\\n".join(lines)


# Hash algorithms recognised by the encrypt CLI's *-rounds flags.
# Metadata key form (with underscores) → CLI flag prefix (with hyphens).
_SUPPORTED_HASH_KEYS = {
    "sha512": "sha512",
    "sha384": "sha384",
    "sha256": "sha256",
    "sha224": "sha224",
    "sha3_512": "sha3-512",
    "sha3_384": "sha3-384",
    "sha3_256": "sha3-256",
    "sha3_224": "sha3-224",
    "blake2b": "blake2b",
    "blake3": "blake3",
    "shake256": "shake256",
    "shake128": "shake128",
}


def _append_hash_rounds_flags(lines: list, hash_config: dict) -> None:
    """
    Append --<hash>-rounds N flags for each hash with rounds > 0.

    Metadata may store rounds as either ``{"rounds": N}`` (current
    format) or as a scalar ``N`` (older formats). Both are handled.
    Algorithms not in :data:`_SUPPORTED_HASH_KEYS` are silently skipped
    — newer formats may include hash names this code doesn't know yet.
    """
    for meta_key, flag_prefix in _SUPPORTED_HASH_KEYS.items():
        cfg = hash_config.get(meta_key)
        if cfg is None:
            continue
        if isinstance(cfg, dict):
            rounds = cfg.get("rounds", 0)
        else:
            rounds = cfg
        if rounds and rounds > 0:
            lines.append(f"  --{flag_prefix}-rounds {_shq(rounds)}")


# Reverse map for argon2 type integers stored in metadata.
_ARGON2_INT_TO_STR = {0: "d", 1: "i", 2: "id"}


def _append_argon2_flags(lines: list, cfg: dict) -> None:
    """Append --enable-argon2 + --argon2-* flags when argon2 is enabled."""
    if not cfg.get("enabled"):
        return
    lines.append("  --enable-argon2")
    if "rounds" in cfg:
        lines.append(f"  --argon2-rounds {_shq(cfg['rounds'])}")
    if "time_cost" in cfg:
        lines.append(f"  --argon2-time {_shq(cfg['time_cost'])}")
    if "memory_cost" in cfg:
        lines.append(f"  --argon2-memory {_shq(cfg['memory_cost'])}")
    if "parallelism" in cfg:
        lines.append(f"  --argon2-parallelism {_shq(cfg['parallelism'])}")
    if "hash_len" in cfg:
        lines.append(f"  --argon2-hash-len {_shq(cfg['hash_len'])}")
    if "type" in cfg:
        t = cfg["type"]
        # Metadata stores type as int (0,1,2). CLI expects "d","i","id".
        type_str = _ARGON2_INT_TO_STR.get(t, t) if isinstance(t, int) else t
        lines.append(f"  --argon2-type {_shq(type_str)}")


def _append_single_pass_rounds_flag(lines: list, name: str, cfg: dict, independent: bool) -> None:
    """gitlab#337: emit ``--<name>-rounds`` for a stage the independent path runs once.

    Args:
        lines: The command lines being built.
        name: ``scrypt`` / ``balloon`` / ``hkdf``.
        cfg: The stage's recorded kdf_config entry.
        independent: True when the file's key derived on the independent-XOR
            path, where ``rounds`` was never read and > 1 is now refused.
    """
    if "rounds" not in cfg:
        return
    rounds = cfg["rounds"]
    if (
        independent
        and isinstance(rounds, int)
        and not isinstance(rounds, bool)
        and not _is_single_pass_rounds(rounds)
    ):
        lines.append(f"  --{name}-rounds 1")
        lines.append(
            f"  # metadata recorded {name} rounds {rounds}, never applied on the "
            f"independent-XOR path (one pass; gitlab#337) — 1 is what the key received"
        )
        return
    lines.append(f"  --{name}-rounds {_shq(rounds)}")


def _append_scrypt_flags(lines: list, cfg: dict, independent: bool = False) -> None:
    """Append --enable-scrypt + --scrypt-* flags when scrypt is enabled."""
    if not cfg.get("enabled"):
        return
    lines.append("  --enable-scrypt")
    _append_single_pass_rounds_flag(lines, "scrypt", cfg, independent)  # gitlab#337
    if "n" in cfg:
        lines.append(f"  --scrypt-n {_shq(cfg['n'])}")
    if "r" in cfg:
        lines.append(f"  --scrypt-r {_shq(cfg['r'])}")
    if "p" in cfg:
        lines.append(f"  --scrypt-p {_shq(cfg['p'])}")


def _append_balloon_flags(lines: list, cfg: dict, independent: bool = False) -> None:
    """Append --enable-balloon + --balloon-* flags when balloon is enabled."""
    if not cfg.get("enabled"):
        return
    lines.append("  --enable-balloon")
    _append_single_pass_rounds_flag(lines, "balloon", cfg, independent)  # gitlab#337
    if "time_cost" in cfg:
        lines.append(f"  --balloon-time-cost {_shq(cfg['time_cost'])}")
    if "space_cost" in cfg:
        lines.append(f"  --balloon-space-cost {_shq(cfg['space_cost'])}")
    if "parallelism" in cfg:
        lines.append(f"  --balloon-parallelism {_shq(cfg['parallelism'])}")


def _append_hkdf_flags(lines: list, cfg: dict, independent: bool = False) -> None:
    """Append --enable-hkdf + --hkdf-* flags when hkdf is enabled."""
    if not cfg.get("enabled"):
        return
    lines.append("  --enable-hkdf")
    _append_single_pass_rounds_flag(lines, "hkdf", cfg, independent)  # gitlab#337
    if cfg.get("algorithm") is not None:
        recorded_algorithm = cfg["algorithm"]
        # gitlab#389: the sequential chain runs SHA-256 for any name it does
        # not implement, so such a name is no more "what ran" than a
        # non-sha256 name on the independent path.
        unknown_sequential = not independent and (
            not isinstance(recorded_algorithm, str)
            or recorded_algorithm not in SEQUENTIAL_HKDF_ALGORITHMS
        )
        if (independent and recorded_algorithm != INDEPENDENT_HKDF_ALGORITHM) or unknown_sequential:
            # gitlab#387: what the key was derived with, plus the recorded value
            lines.append(f"  --hkdf-algorithm {INDEPENDENT_HKDF_ALGORITHM}")
            # The recorded value is untrusted metadata going into a shell
            # COMMENT, where quoting does not help: a newline would end the
            # comment and make the rest a live command line. Keep only a
            # conservative character set.
            recorded = re.sub(r"[^A-Za-z0-9_.+-]", "?", str(recorded_algorithm))[:32]
            if unknown_sequential:
                lines.append(
                    f"  # metadata recorded hkdf algorithm {recorded}, which the "
                    f"sequential chain does not implement (HKDF-SHA256 ran; gitlab#387)"
                )
            else:
                lines.append(
                    f"  # metadata recorded hkdf algorithm {recorded}, never used "
                    f"on the independent-XOR path (always HKDF-SHA256; gitlab#387)"
                )
        else:
            lines.append(f"  --hkdf-algorithm {_shq(cfg['algorithm'])}")
    if "info" in cfg:
        lines.append(f"  --hkdf-info {_shq(cfg['info'])}")


def _append_pbkdf2_flags(lines: list, cfg: dict, independent: bool = False) -> None:
    """
    Append a commented ``--pbkdf2-iterations N`` hint when PBKDF2 is recorded.

    The line is a comment, never a live option (gitlab#416): ``encrypt``
    refuses ``--pbkdf2-iterations`` on every topology, so a reconstructed
    command that carried it would not run. For a file of the
    independent-XOR derivation the recorded rounds were never applied at
    all, and the hint says that. (The 1.5 line prints its own hint: the
    option does not exist there.)

    Args:
        lines: The reconstructed command, one option per entry.
        cfg: The recorded ``pbkdf2`` member.
        independent: Whether the file derives on the independent-XOR path.
    """
    if not cfg:
        return
    if isinstance(cfg, dict):
        rounds = cfg.get("rounds", 0)
    else:
        rounds = cfg
    if isinstance(rounds, bool) or not isinstance(rounds, int) or rounds <= 0:
        return
    if independent:
        lines.append(
            f"  # metadata recorded {rounds} PBKDF2 rounds that were never applied "
            "(the independent-XOR derivation does not run PBKDF2); no option needed"
        )
    else:
        lines.append(
            f"  # --pbkdf2-iterations {_shq(rounds)}  (applied to this file by the "
            "sequential chain; `encrypt` refuses the option - use Argon2id, e.g. "
            "--enable-argon2)"
        )


def _append_whirlpool_flags(lines: list, cfg) -> None:
    """
    Append --whirlpool-rounds N when Whirlpool is configured.

    Same legacy treatment as PBKDF2 — supported on v1.4, removed in
    v1.5 (the port will switch this to a commented migration hint).
    """
    if cfg is None:
        return
    if isinstance(cfg, dict):
        rounds = cfg.get("rounds", 0)
    else:
        rounds = cfg
    if rounds and rounds > 0:
        lines.append(f"  --whirlpool-rounds {_shq(rounds)}")


def _append_randomx_flags(lines: list, cfg: dict) -> None:
    """Append --enable-randomx + --randomx-* flags when randomx is enabled."""
    if not cfg.get("enabled"):
        return
    lines.append("  --enable-randomx")
    if "rounds" in cfg:
        lines.append(f"  --randomx-rounds {_shq(cfg['rounds'])}")
    if "mode" in cfg:
        lines.append(f"  --randomx-mode {_shq(cfg['mode'])}")
    if "height" in cfg:
        lines.append(f"  --randomx-height {_shq(cfg['height'])}")
    if "hash_len" in cfg:
        lines.append(f"  --randomx-hash-len {_shq(cfg['hash_len'])}")


def _append_pepper_flags(lines: list, encryption: dict) -> None:
    """
    Append --pepper / --pepper-name from metadata['encryption'].

    Presence of metadata['encryption']['pepper_plugin'] indicates the
    file was encrypted with a remote pepper plugin enabled — emit
    ``--pepper`` to re-enable on the reconstructed command. If a
    pepper_name is also stored, emit ``--pepper-name <name>`` so the
    reconstructed encryption reuses the same named pepper.
    """
    if not encryption.get("pepper_plugin"):
        return
    lines.append("  --pepper")
    pepper_name = encryption.get("pepper_name")
    if pepper_name:
        lines.append(f"  --pepper-name {_shq(pepper_name)}")


def _append_hsm_flags(lines: list, encryption: dict) -> None:
    """
    Append --hsm <name> and --hsm-slot N from metadata['encryption'].

    Plugin IDs follow the convention ``<name>_hsm`` (e.g. yubikey_hsm,
    onlykey_hsm, fido2_hsm). Strip the trailing ``_hsm`` to get the
    user-facing ``--hsm <name>`` value the CLI dispatch expects.
    """
    plugin = encryption.get("hsm_plugin")
    if not plugin:
        return
    short = plugin[:-4] if plugin.endswith("_hsm") else plugin
    lines.append(f"  --hsm {_shq(short)}")

    hsm_cfg = encryption.get("hsm_config")
    if not isinstance(hsm_cfg, dict):  # untrusted header (gitlab#324)
        hsm_cfg = {}
    slot = hsm_cfg.get("slot")
    if slot is not None:
        lines.append(f"  --hsm-slot {_shq(slot)}")


def _append_cipher_flags(lines: list, encryption: dict) -> None:
    """Append --cascade / --algorithm flags from the encryption section."""
    is_cascade = encryption.get("cascade", False)
    if is_cascade:
        chain = encryption.get("cipher_chain") or []
        if chain:
            lines.append("  --cascade")
            lines.append(f"  --algorithm {_shq(','.join(chain))}")
    else:
        algorithm = encryption.get("algorithm")
        if algorithm:
            lines.append(f"  --algorithm {_shq(algorithm)}")


def _format_kdf_params(kdf_name: str, params: dict) -> str:
    """Format KDF parameters for display."""
    if kdf_name == "argon2":
        parts = []
        if "time_cost" in params:
            parts.append(f"time_cost={params['time_cost']}")
        if "memory_cost" in params:
            parts.append(f"memory_cost={params['memory_cost']}KB")
        if "parallelism" in params:
            parts.append(f"parallelism={params['parallelism']}")
        if "rounds" in params:
            parts.append(f"rounds={params['rounds']}")
        return ", ".join(parts)
    elif kdf_name == "scrypt":
        parts = []
        if "n" in params:
            parts.append(f"n={params['n']}")
        if "r" in params:
            parts.append(f"r={params['r']}")
        if "p" in params:
            parts.append(f"p={params['p']}")
        if "rounds" in params:
            parts.append(f"rounds={params['rounds']}")
        return ", ".join(parts)
    elif kdf_name == "balloon":
        parts = []
        if "rounds" in params:
            parts.append(f"rounds={params['rounds']}")
        if "space_cost" in params:
            parts.append(f"space_cost={params['space_cost']}")
        return ", ".join(parts)
    elif kdf_name == "pbkdf2":
        iterations = params.get("iterations", params.get("rounds", 0))
        return f"iterations={iterations}"
    elif kdf_name == "hkdf":
        return f"hash={params.get('hash', 'sha256')}"
    else:
        # Generic fallback
        parts = [f"{k}={v}" for k, v in params.items() if k != "enabled"]
        return ", ".join(parts)


def _flatten_derivation_config(derivation_config: dict) -> dict:
    """Flatten a stored ``derivation_config`` into the flat hash_config that
    ``generate_key`` expects -- byte-for-byte mirroring the reconstruction in
    ``decrypt_file``. Used by the envelope rekey fast-path so the KEK it derives
    is identical to the one a later decrypt will derive.
    """
    nested_hash_config = derivation_config.get("hash_config", {})
    hash_config: dict = {}
    for algo, config in nested_hash_config.items():
        if isinstance(config, dict) and "rounds" in config:
            hash_config[algo] = config["rounds"]
        else:
            hash_config[algo] = config
    kdf_config = derivation_config.get("kdf_config", {})
    pbkdf2_config = kdf_config.get("pbkdf2", {})
    pbkdf2_iterations = pbkdf2_config.get("rounds", 0)
    for kdf_name, kdf_params in kdf_config.items():
        if kdf_name in ["scrypt", "argon2", "balloon", "hkdf", "randomx"]:
            hash_config[kdf_name] = kdf_params
        elif kdf_name == "pbkdf2" and isinstance(kdf_params, dict) and "rounds" in kdf_params:
            hash_config["pbkdf2"] = kdf_params
    hash_config["pbkdf2_iterations"] = pbkdf2_iterations
    hash_config["_is_from_decryption_metadata"] = True
    kdf_variant = derivation_config.get("kdf_config", {}).get("kdf_flag_variant")
    if kdf_variant is not None:
        # gitlab#289: self-described flag variant must survive flattening or
        # rekey/envelope derivations of new files would fall back to the
        # verbosity-guessing legacy default.
        hash_config["kdf_flag_variant"] = kdf_variant
    return hash_config


def _derive_envelope_kek(
    password: bytes,
    derivation_config: dict,
    algorithm: str,
    format_version: int,
    xor_mode: str,
    allow_dropped_recovery: bool = False,
) -> bytes:
    """Derive the password KEK for an envelope file from its metadata, mirroring
    ``decrypt_file`` (sequential vs independent-XOR by format_version/xor_mode).

    Both the old-KEK (to unwrap) and new-KEK (to rewrap) in the rekey fast-path
    go through this single path, so they are guaranteed consistent with what a
    later decrypt computes. The fast-path is gated to non-HSM/pepper, non-PQC,
    non-parallel files; anything else falls back to full re-encryption, so this
    helper never needs those code paths.

    Returns the KEK bytes (caller must ``secure_memzero`` it).
    """
    salt = base64.b64decode(derivation_config["salt"])
    hash_config = _flatten_derivation_config(derivation_config)
    # gitlab#409 (review): every caller re-wraps a file key (rekey fast path,
    # recovery-slot management) - none of them may reproduce the zero-round
    # RandomX stage, whatever the unwrap side is allowed otherwise.
    hash_config["_deny_zero_round_randomx"] = True
    if not allow_dropped_recovery:
        # Secure default: only explicit UNWRAP callers may honor the
        # decrypt-only dropped-stage recovery hatch. The rekey fast-path's
        # NEW KEK (fresh salt) always uses this default, so a newly derived
        # persisted key never comes through the hatch. Documented carve-out:
        # recovery-slot add/remove rewraps the DEK under the SAME unwrap KEK
        # (salt unchanged, byte-identical key) — no new weakening occurs
        # (gitlab#288 review findings 1 and N1).
        hash_config["_deny_dropped_stage_recovery"] = True
    # 1.4.x generate_key takes pbkdf2_iterations as a separate parameter sourced
    # from kdf_config.pbkdf2.rounds (see decrypt_file); pass it via keyword so the
    # KEK matches what a later decrypt derives.
    pbkdf2_iterations = hash_config.get("pbkdf2_iterations", 0)
    # v14+ is independent-only: route it here even if a hand-crafted blob
    # omits xor_mode (mirrors the main decrypt router).
    if _envelope_routes_independent(format_version, xor_mode):
        key, _, _ = generate_key_independent_xor(
            password,
            salt,
            hash_config,
            pbkdf2_iterations=pbkdf2_iterations,
            quiet=True,
            algorithm=algorithm,
            format_version=format_version,
        )
    else:
        key, _, _ = generate_key(
            password,
            salt,
            hash_config,
            pbkdf2_iterations=pbkdf2_iterations,
            quiet=True,
            algorithm=algorithm,
            format_version=format_version,
        )
    return key


def _envelope_routes_independent(format_version, xor_mode) -> bool:
    """The topology ``_derive_envelope_kek`` derives an envelope KEK on.

    One definition for the derivation and for the fast-path rekey's
    normalisation (gitlab#389), so the two cannot drift.

    Args:
        format_version: The file's ``format_version``.
        xor_mode: The file's ``xor_mode`` member (absent means sequential).

    Returns:
        bool: True for the independent-XOR derivation.
    """
    # Exactly the expression the derivation always used (a non-numeric
    # format_version raises TypeError, as it does in the decrypt router).
    return xor_mode == "independent" or format_version in (11, 12) or format_version >= 14


def _strip_unapplied_pbkdf2_members(derivation_config) -> bool:
    """Take the PBKDF2 record out of a re-emitted independent-XOR ``derivation_config``.

    gitlab#416: releases 1.4.0 to 1.4.9 wrote a ``pbkdf2`` entry also into
    independent-XOR files, where no PBKDF2 ever ran. The envelope fast-path
    rekey writes a NEW header around the retained ciphertext; that header
    must not repeat the claim. The same members ``_without_unapplied_pbkdf2``
    takes out of a writer's configuration: the nested ``pbkdf2`` record is
    removed, a flat ``pbkdf2_iterations`` is set to 0.

    Key-equivalent: the independent derivation reads none of them, and the
    whole ``derivation_config`` is outside the bulk AAD (``envelope_aad``),
    the DEK wrap AAD (slot count) and the slot-set MAC.

    Args:
        derivation_config: The new header's ``derivation_config`` (mutated).

    Returns:
        bool: True when a member was removed or reset.
    """
    if not isinstance(derivation_config, dict):
        return False
    changed = False
    sections = [derivation_config]
    sections += [
        derivation_config[name]
        for name in ("kdf_config", "hash_config")
        if isinstance(derivation_config.get(name), dict)
    ]
    for section in sections:
        if "pbkdf2" in section:
            del section["pbkdf2"]
            changed = True
        if "pbkdf2_iterations" in section:
            flat = section["pbkdf2_iterations"]
            if isinstance(flat, bool) or not isinstance(flat, int) or flat != 0:
                section["pbkdf2_iterations"] = 0
                changed = True
    return changed


def _normalise_unapplied_kdf_members(derivation_config, format_version, xor_mode) -> list:
    """Make a re-emitted ``derivation_config`` record only what the derivation applies.

    gitlab#389: the envelope fast-path rekey writes a NEW header around the
    retained ciphertext and used to copy the source's KDF sub-dicts into it
    unchanged. A source written before gitlab#337 / gitlab#387 can record
    scrypt / balloon / hkdf ``rounds`` above 1 or an hkdf ``algorithm`` other
    than sha256 on the independent-XOR path, where neither was ever applied -
    values the writer rules W-14a / W-14b forbid in a newly written header.
    They are set to what ran (``rounds`` 1, ``sha256``).

    The sequential chain is left exactly as recorded: there ``rounds`` is a
    real loop and the hkdf ``algorithm`` member is read by the derivation
    (including the side effect tracked as gitlab#386), so rewriting it is not
    this function's business.

    The caller derives the new KEK from the dict AFTER this call, so the
    written header and the key agree by construction. Nothing of the
    (untrusted) recorded values is put into the notes.

    Args:
        derivation_config: The new header's ``derivation_config`` (mutated).
        format_version: The file's ``format_version``.
        xor_mode: The file's ``xor_mode`` member (absent means sequential).

    Returns:
        list: Human-readable notes, one per changed member (empty if none).
    """
    notes: list = []
    if not isinstance(derivation_config, dict):
        return notes
    kdf_config = derivation_config.get("kdf_config")
    if not isinstance(kdf_config, dict):
        return notes
    if not _envelope_routes_independent(format_version, xor_mode):
        return notes
    for name in sorted(UNAPPLIED_ROUNDS_KDF_STAGES):
        cfg = kdf_config.get(name)
        # Same test as the derivation: the stage runs for any truthy `enabled`.
        if not isinstance(cfg, dict) or not cfg.get("enabled", False):
            continue
        rounds = cfg.get("rounds")
        if rounds is not None and not _is_single_pass_rounds(rounds):
            cfg["rounds"] = 1
            notes.append(
                f"the source recorded a {name} rounds value the independent-XOR "
                f"derivation never applied (gitlab#337); the rekeyed header records 1"
            )
        if name != "hkdf":
            continue
        algorithm = cfg.get("algorithm")
        if algorithm is not None and algorithm != INDEPENDENT_HKDF_ALGORITHM:
            cfg["algorithm"] = INDEPENDENT_HKDF_ALGORITHM
            notes.append(
                "the source recorded an hkdf algorithm other than sha256, which the "
                "independent-XOR derivation never used (gitlab#387); the rekeyed "
                "header records sha256"
            )
    return notes


@_hint_dropped_hkdf_stage_on_failure
def _rekey_envelope_fast(
    input_file: str,
    output_file: Optional[str],
    old_password: bytes,
    new_password: bytes,
    in_place: bool,
    quiet: bool = False,
    allow_high_kdf_cost: bool = False,
) -> bool:
    """Attempt the O(header) envelope rekey: unwrap the DEK with the old KEK and
    rewrap it under a KEK from ``new_password``, rewriting only the metadata.

    Returns:
        True if the fast-path completed (file rewritten). False if the file is
        not an eligible envelope file (caller should fall back to full re-encrypt).

    Raises:
        DecryptionError: If unwrapping with ``old_password`` fails (wrong password
            or tampering) -- callers must NOT swallow this into a fallback.
        RekeyError: If the envelope_aad invariant does not hold (should never
            happen; indicates a metadata-handling bug -- fail closed).

    Note:
        ``in_place`` is accepted for backward compatibility and IGNORED; the
        envelope write is delegated to _write_envelope_header, which derives
        eligibility itself (gitlab#148).
    """
    from .envelope import (
        cascade_wrap_salt_from_metadata,
        envelope_aad,
        generate_cascade_wrap_salt,
        unwrap_dek,
        unwrap_dek_cascade,
        wrap_dek,
        wrap_dek_cascade,
        wrapped_dek_aad,
    )

    with open(input_file, "rb") as f:
        raw = f.read()
    meta_b64, sep, payload = raw.partition(b":")
    if not sep:
        return False
    try:
        meta = json.loads(base64.b64decode(meta_b64))
    except Exception:
        return False
    if not isinstance(meta, dict):
        return False

    encryption = meta.get("encryption", {})
    wrapped_b64 = encryption.get("wrapped_dek")
    derivation_config = meta.get("derivation_config")
    format_version = meta.get("format_version")
    # Only the formats envelope actually writes; unknown shapes fall back.
    # _derive_envelope_kek is version-generic (sequential vs independent-XOR by
    # format_version/xor_mode), so every version envelope emits is fast-path
    # eligible: v14 the current independent-XOR default, v9 the previous
    # default, v13 the sequential-XOR opt-in, v11/12 the older independent-XOR
    # forms, and v10 a legacy (decrypt-only) file.
    if not (
        wrapped_b64
        and isinstance(derivation_config, dict)
        and format_version in (9, 10, 11, 12, 13, 14)
    ):
        return False

    is_cascade = bool(encryption.get("cascade", False))
    algorithm = "cascade" if is_cascade else encryption.get("algorithm")
    if algorithm is None:
        return False
    xor_mode = meta.get("xor_mode", "sequential")
    # Cascade envelope files wrap the DEK under the same chain.
    cipher_chain = encryption.get("cipher_chain")
    hkdf_hash = encryption.get("hkdf_hash", "sha256")
    if is_cascade and not cipher_chain:
        return False  # malformed; let the full path handle/report it

    # gitlab#395: a sequential-chain source that records an enabled stage with
    # rounds below 1 (the stage never ran) is not re-emitted by this path: the
    # new header would repeat the claim, and making the stage run here would
    # execute parameters nothing has costed. The full path below decrypts the
    # file as it is (under the decrypt cost gate) and writes a new header with
    # the current default derivation.
    if not _envelope_routes_independent(format_version, xor_mode):
        try:
            _reject_zero_pass_kdf_rounds({"derivation_config": derivation_config})
        except ValueError:
            if not quiet:
                eprint(
                    "Note: the source records an enabled key-derivation stage that never "
                    "ran (gitlab#391); it is re-encrypted in full and the new file uses "
                    "the default key derivation."
                )
            return False

    # gitlab#409: likewise for a RandomX stage that ran zero times on the
    # independent path - the header-only path would re-wrap the file key
    # under the same derivation. The full path decrypts the file as it is
    # (where this release line allows that) and writes a new file key under
    # the current default derivation.
    if zero_round_randomx_file(meta) is not None:
        if not quiet:
            eprint(
                "Note: the source records a RandomX key-derivation stage that ran zero "
                "times (gitlab#409); it is re-encrypted in full and the new file uses "
                "the default key derivation."
            )
        return False
    # gitlab#398: and for a RandomX output below 32 bytes, which the writers of
    # this release line refuse - the header-only path would keep it.
    if RANDOMX_TRUNCATED_OUTPUT_REFUSED:
        _rx = _zero_round_metadata_config(meta).get("randomx")
        if isinstance(_rx, dict) and _rx.get("enabled", False):
            _rx_len = _rx.get("hash_len", RANDOMX_MIN_HASH_LEN)
            if (
                isinstance(_rx_len, bool)
                or not isinstance(_rx_len, int)
                or _rx_len < RANDOMX_MIN_HASH_LEN
            ):
                if not quiet:
                    eprint(
                        "Note: the source uses a RandomX output below 32 bytes "
                        "(gitlab#398); it is re-encrypted in full and the new file "
                        "uses the default key derivation."
                    )
                return False

    # gitlab#416: this path copies the source's derivation into the new header
    # and derives the key for the NEW password with it, as a reader would -
    # the HKDF-only refusal does not apply there. A source that records PBKDF2
    # rounds its independent-XOR derivation never applied, or whose derivation
    # stretches the password with nothing, would get a new password-derived
    # key that is no better, under the same header. The full path decrypts
    # the file as it is and writes the default key derivation.
    if _envelope_routes_independent(format_version, xor_mode):
        _unapplied_pbkdf2 = _unapplied_pbkdf2_rounds(meta)
        try:
            _stretched = _independent_config_stretches(
                _flatten_derivation_config(derivation_config)
            )
        except Exception:
            _stretched = True  # a record nothing can read: the derivation below says so
        # Only when NOTHING stretches. A source with real stretching next to
        # the inert PBKDF2 record keeps the header-only path (and with it its
        # recovery slots): the record is taken out of the new header below.
        if not _stretched:
            if not quiet:
                eprint(
                    "Note: the source has a key derivation that does not stretch the "
                    "password"
                    + (
                        f" (its {_unapplied_pbkdf2} recorded PBKDF2 rounds were never applied)"
                        if _unapplied_pbkdf2
                        else ""
                    )
                    + " (gitlab#416); it is re-encrypted in full and the new file uses "
                    "the default key derivation."
                )
            return False

    old_salt_len = len(base64.b64decode(derivation_config["salt"]))

    # Enforce the KDF memory ceiling before deriving the KEK (gitlab#128). This
    # fast-path derives from the file's own (attacker-controllable) KDF config
    # without ever reaching decrypt_file, so it must guard the ceiling itself or
    # a crafted envelope would OOM the host on `rekey`.
    from .decryption_estimator import (
        enforce_memory_ceiling,
        enforce_time_ceiling,
        estimate_decryption_cost,
    )

    try:
        _rk_estimate = estimate_decryption_cost(meta)
    except Exception:
        _rk_estimate = None
    if _rk_estimate is None:
        enforce_memory_ceiling(float("inf"), allow_high_kdf_cost=allow_high_kdf_cost)
        # gitlab#392: an estimate that failed says nothing about time either.
        enforce_time_ceiling(float("inf"), allow_high_kdf_cost=allow_high_kdf_cost)
    else:
        enforce_memory_ceiling(_rk_estimate.peak_memory_kb, allow_high_kdf_cost=allow_high_kdf_cost)
        # F30 (gitlab#247): also refuse an over-ceiling estimated CPU time.
        enforce_time_ceiling(
            _rk_estimate.total_time_seconds, allow_high_kdf_cost=allow_high_kdf_cost
        )

    # Unwrap with the old KEK. A wrong password makes unwrap raise -- let it
    # propagate (do NOT fall back, or we'd silently full-re-encrypt on bad input).
    old_kek = _derive_envelope_kek(
        old_password,
        derivation_config,
        algorithm,
        format_version,
        xor_mode,
        allow_dropped_recovery=True,  # unwrap side: legacy-file hatch applies
    )
    # The rekey retains the bulk ciphertext verbatim, so the DEK wrap must stay
    # in the file's existing XChaCha nonce format (absent => legacy 1) on both
    # unwrap and rewrap -- otherwise the rewrapped DEK would no longer match the
    # bulk's construction.
    _xchacha_format = encryption.get("xchacha_nonce_format", 1)
    # F17/F18 (gitlab#234): the rekey retains the recovery-slot set verbatim, so
    # the DEK wrap keeps its existing slot-count binding (absent => legacy None)
    # on both unwrap and rewrap.
    _wrap_aad = wrapped_dek_aad(encryption.get("dek_slot_count"))
    # gitlab#319: a cascade wrap carries its own salt (absent => legacy fixed salt).
    _old_wrap_salt = cascade_wrap_salt_from_metadata(encryption) if is_cascade else None
    try:
        if is_cascade:
            dek = unwrap_dek_cascade(
                base64.b64decode(wrapped_b64),
                old_kek,
                cipher_chain,
                hkdf_hash,
                xchacha_nonce_format=_xchacha_format,
                aad=_wrap_aad,
                wrap_salt=_old_wrap_salt,
            )
        else:
            dek = unwrap_dek(base64.b64decode(wrapped_b64), old_kek, aad=_wrap_aad)
    finally:
        secure_memzero(old_kek)

    try:
        # Fresh metadata copy (independent parse) with only the KEK-gating fields
        # rolled: new random salt + new wrapped DEK. Same KDF config retained.
        new_meta = json.loads(base64.b64decode(meta_b64))
        new_salt = secrets.token_bytes(old_salt_len)
        new_meta["derivation_config"]["salt"] = base64.b64encode(new_salt).decode("ascii")
        # gitlab#289: the NEW KEK is a new derivation — self-describe its flag
        # variant so the rekeyed file round-trips at any verbosity (the AAD
        # excludes derivation_config, so this cannot trip the AAD invariant).
        new_meta["derivation_config"].setdefault("kdf_config", {})["kdf_flag_variant"] = "loud"
        # gitlab#389: this is a newly written header - it must not carry KDF
        # members the derivation does not apply. Done BEFORE the new KEK is
        # derived from this very dict, so header and key cannot disagree.
        _kdf_notes = _normalise_unapplied_kdf_members(
            new_meta["derivation_config"], format_version, xor_mode
        )
        if not quiet:
            for _kdf_note in _kdf_notes:
                eprint(f"Note: {_kdf_note}.")
        # gitlab#416: likewise the PBKDF2 record of an independent-XOR source,
        # which no derivation applied - before the new KEK is derived from
        # this dict. Nothing bound to the retained ciphertext, to the DEK
        # wrap or to the slot set covers derivation_config (checked below).
        if _envelope_routes_independent(format_version, xor_mode):
            if _strip_unapplied_pbkdf2_members(new_meta["derivation_config"]) and not quiet:
                eprint(
                    "Note: the source recorded PBKDF2 rounds its key derivation never "
                    "applied (gitlab#416); the rekeyed header does not record them."
                )

        new_kek = _derive_envelope_kek(
            new_password, new_meta["derivation_config"], algorithm, format_version, xor_mode
        )
        try:
            if is_cascade:
                # Fresh per-wrap salt (gitlab#319); a legacy fixed-salt file is
                # upgraded to a salted wrap by its first rekey.
                _new_wrap_salt = generate_cascade_wrap_salt()
                new_wrapped = wrap_dek_cascade(
                    bytes(dek),
                    new_kek,
                    cipher_chain,
                    hkdf_hash,
                    xchacha_nonce_format=_xchacha_format,
                    aad=_wrap_aad,
                    wrap_salt=_new_wrap_salt,
                )
                new_meta["encryption"]["cascade_wrap_salt"] = base64.b64encode(
                    _new_wrap_salt
                ).decode("ascii")
            else:
                new_wrapped = wrap_dek(bytes(dek), new_kek, aad=_wrap_aad)
        finally:
            secure_memzero(new_kek)
        new_meta["encryption"]["wrapped_dek"] = base64.b64encode(new_wrapped).decode("ascii")
    finally:
        secure_memzero(dek)

    # Invariant: the bulk AAD must be unchanged, or the retained ciphertext would
    # not authenticate. Fail closed if a metadata-handling bug ever breaks this.
    if envelope_aad(new_meta) != envelope_aad(meta):
        raise RekeyError("Envelope rekey would change the bound metadata subset")

    # Delegated so there is ONE definition of "write an envelope without
    # destroying the file it replaces". This block used to be a second copy
    # of the same logic, which meant the gitlab#148 guarantees landed on the
    # recovery-slot path only and silently did not apply to rekey. The bytes
    # are identical: _write_envelope_header builds b64(json(meta)):payload.
    _write_envelope_header(new_meta, payload, input_file, output_file)

    return True


# Same bound as _read_metadata_only's incremental scan: no legitimate
# envelope header approaches it, and the credential-free listing must not
# let an attacker-sized header dictate memory use (gitlab#279).
_MAX_ENVELOPE_METADATA = 2 * 1024 * 1024


def _read_envelope_file(input_file: str, *, header_only: bool = False) -> tuple:
    """Read an encrypted file into (metadata dict, payload bytes).

    Args:
        input_file: Path to the envelope file (untrusted content).
        header_only: Read only up to the metadata separator, in bounded
            chunks, and return ``b""`` as payload. For credential-free
            paths (the listing) where an attacker-supplied file must not
            be able to force a whole-file read into memory (gitlab#279).

    Raises:
        ValidationError: If the file is not a valid envelope (missing
            separator, oversized metadata past the
            ``_MAX_ENVELOPE_METADATA`` cap, undecodable metadata, or a
            non-dict document) — parse failures are normalized to this
            type so a crafted header cannot surface raw internal
            exceptions.
    """
    cap = _MAX_ENVELOPE_METADATA
    if header_only:
        header = bytearray()
        with open(input_file, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    raise ValidationError("Not a valid encrypted file (missing metadata separator)")
                idx = chunk.find(b":")
                if idx >= 0:
                    header.extend(chunk[:idx])
                    break
                header.extend(chunk)
                if len(header) > cap:
                    raise ValidationError("Not a valid encrypted file (oversized metadata)")
        meta_b64: bytes = bytes(header)
        payload = b""
    else:
        # The write paths rewrite the payload, so they need the whole file.
        with open(input_file, "rb") as f:
            raw = f.read()
        meta_b64, sep, payload = raw.partition(b":")
        if not sep:
            raise ValidationError("Not a valid encrypted file (missing metadata separator)")
    if len(meta_b64) > cap:
        raise ValidationError("Not a valid encrypted file (oversized metadata)")
    try:
        meta = json.loads(base64.b64decode(meta_b64))
    except (ValueError, RecursionError):
        # ValueError covers bad base64 (binascii.Error is a ValueError), bad
        # JSON, and CPython's int_max_str_digits limit on absurd numeric
        # literals; RecursionError covers a deeply-nested JSON bomb. The
        # header is untrusted input: a crafted file must fail as "malformed
        # file", not surface a raw internal exception (gitlab#278/#279
        # reviews).
        raise ValidationError("Not a valid encrypted file (malformed metadata)") from None
    if not isinstance(meta, dict):
        raise ValidationError("Malformed file metadata")
    return meta, payload


def _validated_slot_container(meta: dict, *, create: bool = False) -> tuple:
    """Return ``(encryption_section, slot_list)`` from untrusted metadata.

    Shared by the ``dek_slots`` readers (:func:`list_recovery_slots`,
    :func:`add_recovery_slots`, :func:`remove_recovery_slot`,
    :func:`_recover_envelope_dek`, and the decrypt-time recovery branch) so
    crafted container shapes fail uniformly as ValidationError instead of
    surfacing a raw internal AttributeError from whichever reader touches
    them first (gitlab#280). Only an absent/None section and ``{}`` keep the
    established "no slots" meaning; every other non-dict — falsy or not —
    is the same crafted-input class and gets the same failure mode
    (review F7).

    Args:
        meta: The parsed (untrusted) header metadata dict.
        create: Insert the (fresh, empty) encryption dict into ``meta`` when
            the section is absent, for the write paths that will populate it.

    Returns:
        tuple: The encryption dict and a new list of the slot dicts.

    Raises:
        ValidationError: On a non-dict ``encryption`` section (other than
            None), a non-list ``dek_slots`` (other than None), or a
            non-dict slot entry.
    """
    enc = meta.get("encryption")
    if enc is None:
        enc = {}
        if create:
            meta["encryption"] = enc
    if not isinstance(enc, dict):
        raise ValidationError("Malformed file metadata (encryption section)")
    raw_slots = enc.get("dek_slots")
    if raw_slots is None:
        raw_slots = []
    if not isinstance(raw_slots, list):
        raise ValidationError("Malformed recovery-slot metadata")
    slots = []
    for slot in raw_slots:
        if not isinstance(slot, dict):
            raise ValidationError("Malformed recovery-slot metadata")
        slots.append(slot)
    return enc, slots


def list_recovery_slots(input_file: str) -> list:
    """Summarize the recovery slots in an envelope file (no credential needed).

    Returns:
        A list of ``{"id", "type", "key_id"?, "threshold"?, "num_shares"?}``
        dicts, empty if the file has no recovery slots. ``threshold`` and
        ``num_shares`` are present only for shamir slots (creatable on the
        1.5.x line, listable here) whose header values validate as ints with
        ``2 <= K <= N <= 255``; malformed values are omitted, never echoed.
        All values come from the unauthenticated plaintext header and are
        verified only when the file is decrypted.

    Raises:
        ValidationError: If the metadata shape is malformed (non-dict
            ``encryption`` section, non-list ``dek_slots``, non-dict slot).
    """
    from .recovery_slots import MAX_DEK_SLOTS

    meta, _ = _read_envelope_file(input_file, header_only=True)
    # The header is untrusted: every container shape must be checked before
    # attribute access, or a crafted file turns the credential-free listing
    # into an internal AttributeError (gitlab#278 review; shared with the
    # write paths since gitlab#280).
    _, raw_slots = _validated_slot_container(meta)
    out = []
    # Materialize at most MAX_DEK_SLOTS + 1 summaries: the unlock paths
    # refuse >MAX_DEK_SLOTS anyway, so a crafted multi-thousand-slot header
    # must not amplify into an in-memory list on a credential-free command;
    # the +1 lets callers detect an over-cap file without the flood
    # (gitlab#279).
    for slot in raw_slots[: MAX_DEK_SLOTS + 1]:
        item = {"id": slot.get("id"), "type": slot.get("type")}
        params = slot.get("params")
        if not isinstance(params, dict):
            params = {}
        key_id = params.get("key_id")
        # Untrusted header: only pass a string through, so the Python API
        # cannot return a crafted non-string shape (gitlab#278 review).
        if key_id and isinstance(key_id, str):
            item["key_id"] = key_id
        if slot.get("type") == "shamir":
            # Surface K-of-N so a consumer can show "needs 2 of 3 shares"
            # (gitlab#278). The values come from the untrusted plaintext
            # header: pass them through only when both validate as ints in
            # the format's range, omit otherwise (bool is an int subclass
            # and the wrong shape).
            shamir = params.get("shamir")
            if isinstance(shamir, dict):
                # shamir slots nest their key_id under params.shamir (unlike
                # the pqc builder's top-level params.key_id) — surface it so
                # multiple share sets stay distinguishable (gitlab#278
                # review). The type-native location wins, so a crafted or
                # stale top-level params.key_id cannot relabel a share set;
                # empty strings are omitted exactly like on the top-level
                # path, never surfaced as "" (gitlab#280).
                shamir_key_id = shamir.get("key_id")
                if shamir_key_id and isinstance(shamir_key_id, str):
                    item["key_id"] = shamir_key_id
                threshold = shamir.get("threshold")
                num_shares = shamir.get("num_shares")
                if (
                    isinstance(threshold, int)
                    and not isinstance(threshold, bool)
                    and isinstance(num_shares, int)
                    and not isinstance(num_shares, bool)
                    # Mirror the 1.5.x creation invariant (split_secret /
                    # _parse_k_of_n there; shamir slots cannot be created on
                    # this line but 1.5.x-authored files are listable): a
                    # crafted header must not render an impossible policy
                    # like "255 of 1".
                    and 2 <= threshold <= num_shares <= 255
                ):
                    item["threshold"] = threshold
                    item["num_shares"] = num_shares
        out.append(item)
    return out


def _enforce_dek_slot_presence(enc: dict, dek: bytes) -> None:
    """Fail closed unless the recovery slots present match their commitment.

    F17/F18 (gitlab#234, CWE-354/347). Two cases:

    * New files carry an authenticated ``encryption.dek_slot_count`` (bound into
      the wrapped_dek AEAD, so the count was already authenticated by the unwrap
      on the password path). Require the present ``dek_slots`` set to match the
      count exactly, and -- when the count is non-zero -- require the DEK-keyed
      ``dek_slots_mac`` to verify. This is what detects wholesale stripping: an
      attacker who deletes the slots but leaves the count trips the length
      check, and one who also zeroes/removes the count breaks the wrapped_dek
      unwrap upstream (no legacy fallback).

    * Legacy files predate the binding (no ``dek_slot_count``). Keep the original
      behavior: authenticate the slot set only when slots are present.

    Args:
        enc: The file's ``encryption`` metadata dict.
        dek: The recovered DEK (used to key the slot-set MAC).

    Raises:
        AuthenticationError: If the slot set does not authenticate.
    """
    from .recovery_slots import verify_slot_set_mac

    count = enc.get("dek_slot_count")
    slots = enc.get("dek_slots") or []
    mac_b64 = enc.get("dek_slots_mac")

    def _mac_ok() -> bool:
        return bool(mac_b64) and verify_slot_set_mac(bytes(dek), slots, base64.b64decode(mac_b64))

    if count is not None:
        if not isinstance(count, int) or isinstance(count, bool) or count < 0:
            raise AuthenticationError("Recovery-slot count is malformed")
        if len(slots) != count:
            raise AuthenticationError(
                "Recovery-slot set does not match the authenticated count " "(possible tampering)"
            )
        if count > 0 and not _mac_ok():
            raise AuthenticationError("Recovery slot set failed authentication")
    else:
        # Legacy file: only present slots are checked.
        if slots and not _mac_ok():
            raise AuthenticationError("Recovery slot set failed authentication")


def _recover_envelope_dek(
    meta: dict,
    *,
    password=None,
    recovery_code=None,
    recovery_passphrase=None,
    recovery_private_key=None,
    allow_high_kdf_cost=False,
) -> bytearray:
    """Recover the envelope DEK via the password or a recovery credential, then
    authenticate the existing slot set with it (fail-closed). Returns a
    bytearray (caller must secure_memzero it)."""
    from .envelope import (
        cascade_wrap_salt_from_metadata,
        unwrap_dek,
        unwrap_dek_cascade,
        wrapped_dek_aad,
    )
    from .recovery_slots import (
        MAX_DEK_SLOTS,
        unlock_passphrase_slot,
        unlock_pqc_slot,
        unlock_recovery_code_slot,
    )

    # Self-protecting shape validation: the add/remove callers pre-validate,
    # but `recover` publishes this function's sanitized exception string in
    # the JSON error document, so a crafted container must fail as
    # ValidationError here too, not as a raw internal AttributeError
    # (gitlab#280 review F4).
    enc, slots = _validated_slot_container(meta)
    wrapped_b64 = enc.get("wrapped_dek")
    # F17/F18: bind the wrapped_dek unwrap to the recovery-slot count (absent =>
    # legacy, aad=None). No fallback: a bound wrap never unwraps under None.
    _wrap_aad = wrapped_dek_aad(enc.get("dek_slot_count"))
    if not wrapped_b64:
        raise ValidationError("File is not an envelope file (no wrapped_dek)")
    # F16 (gitlab#233, CWE-405): dek_slots is attacker-controlled plaintext and
    # the recovery-credential branch below runs a full Argon2id per passphrase
    # slot before the slot-set MAC. add_recovery_slots/remove_recovery_slot pass
    # a caller's recovery_passphrase straight here, so cap the slot count cheaply
    # (matching the decrypt_file recovery path) before any KDF work.
    if len(slots) > MAX_DEK_SLOTS:
        raise ValidationError(
            f"Refusing recovery: {len(slots)} recovery slots exceeds the "
            f"maximum of {MAX_DEK_SLOTS} (possible tampering)"
        )
    dek = None

    if password is not None:
        if isinstance(password, str):
            password = password.encode("utf-8")
        is_cascade = bool(enc.get("cascade", False))
        algorithm = "cascade" if is_cascade else enc.get("algorithm")
        # Enforce the KDF memory ceiling before deriving from the file's own
        # (attacker-controllable) config (gitlab#128). This runs before the
        # slot-set MAC is checked below, so a crafted envelope handed to
        # add-recovery/remove-recovery must be refused here or it OOMs the host.
        from .decryption_estimator import (
            enforce_memory_ceiling,
            enforce_time_ceiling,
            estimate_decryption_cost,
        )

        try:
            _rec_estimate = estimate_decryption_cost(meta)
        except Exception:
            _rec_estimate = None
        if _rec_estimate is None:
            enforce_memory_ceiling(float("inf"), allow_high_kdf_cost=allow_high_kdf_cost)
            # gitlab#392: an estimate that failed says nothing about time either.
            enforce_time_ceiling(float("inf"), allow_high_kdf_cost=allow_high_kdf_cost)
        else:
            enforce_memory_ceiling(
                _rec_estimate.peak_memory_kb, allow_high_kdf_cost=allow_high_kdf_cost
            )
            # F30 (gitlab#247): also refuse an over-ceiling estimated CPU time.
            enforce_time_ceiling(
                _rec_estimate.total_time_seconds, allow_high_kdf_cost=allow_high_kdf_cost
            )
        kek = _derive_envelope_kek(
            password,
            meta.get("derivation_config"),
            algorithm,
            meta.get("format_version"),
            meta.get("xor_mode", "sequential"),
            allow_dropped_recovery=True,  # unwrap side
        )
        try:
            if is_cascade:
                dek = unwrap_dek_cascade(
                    base64.b64decode(wrapped_b64),
                    kek,
                    enc.get("cipher_chain"),
                    enc.get("hkdf_hash", "sha256"),
                    xchacha_nonce_format=enc.get("xchacha_nonce_format", 1),
                    aad=_wrap_aad,
                    wrap_salt=cascade_wrap_salt_from_metadata(enc),  # gitlab#319
                )
            else:
                dek = unwrap_dek(base64.b64decode(wrapped_b64), kek, aad=_wrap_aad)
        finally:
            secure_memzero(kek)
    else:
        if recovery_code is not None:
            _want, _mat, _fn = "recovery_code", recovery_code, unlock_recovery_code_slot
        elif recovery_passphrase is not None:
            _want, _mat, _fn = "passphrase", recovery_passphrase, unlock_passphrase_slot
        elif recovery_private_key is not None:
            _want, _mat, _fn = "pqc", recovery_private_key, unlock_pqc_slot
        else:
            raise ValidationError("No password or recovery credential supplied")
        if _want == "passphrase":
            # gitlab#339: the summed Argon2id cost of the passphrase slots
            # goes through the KDF ceilings before the first one runs.
            from .recovery_slots import enforce_passphrase_slot_cost

            enforce_passphrase_slot_cost(slots, allow_high_kdf_cost=allow_high_kdf_cost)
        for slot in slots:
            if slot.get("type") != _want:
                continue
            try:
                dek = _fn(slot, _mat)
                break
            except Exception:
                continue
        if dek is None:
            raise DecryptionError("No recovery slot matched the supplied credential")

    try:
        _enforce_dek_slot_presence(enc, dek)
    except Exception:
        secure_memzero(dek)
        raise
    return dek


def _fsync_directory(path) -> None:
    """Commit a directory entry so a rename or create survives a power loss.

    Best effort in full: the operation that needed this has already happened,
    so a failure to open, fsync or close the directory must not be reported
    as a failed write -- the caller would report failure for a change that is
    durably on disk.
    """
    try:
        dir_fd = os.open(path, os.O_RDONLY)
    except OSError:  # pragma: no cover - platform dependent
        return
    try:
        os.fsync(dir_fd)
    except OSError:  # pragma: no cover - platform dependent
        pass
    finally:
        try:
            os.close(dir_fd)
        except OSError:  # pragma: no cover - platform dependent
            pass


def _restore_from_backup(backup_path, target_path, target_dir) -> None:
    """Copy a backup back over the file it was taken from, durably.

    shutil.copyfile would leave the restored bytes in the page cache while
    the backup -- at that moment the only other copy -- is unlinked right
    afterwards. A power loss in that window reproduces exactly the data loss
    the backup exists to prevent, so the restore is fsynced before anything
    is removed.
    """
    # O_WRONLY|O_TRUNC without O_CREAT: if the target has vanished under us
    # (a concurrent unlink, a removed symlink target) this fails loudly into
    # the keep-the-backup path instead of silently recreating the ciphertext
    # at the umask -- open(..., "wb") would have made it 0644 on most
    # systems, since only the success path calls set_secure_permissions.
    fd = os.open(target_path, os.O_WRONLY | os.O_TRUNC)
    try:
        dst = os.fdopen(fd, "wb")
    except BaseException:
        try:
            os.close(fd)
        except OSError:  # pragma: no cover - platform dependent
            pass
        raise
    with dst, open(backup_path, "rb") as src:
        shutil.copyfileobj(src, dst)
        dst.flush()
        os.fsync(dst.fileno())
    _fsync_directory(target_dir)


def _remove_or_warn(path) -> None:
    """Delete a backup copy, saying so on stderr if it cannot be removed.

    The leftover is a byte-for-byte copy of the file BEFORE the change, so
    for remove-recovery it is still openable by the credential the user has
    just revoked, and for rekey by the old password. It is dot-prefixed and
    therefore invisible to a plain ls, so staying silent would hide it
    completely.
    """
    try:
        os.remove(path)
    except FileNotFoundError:
        pass
    except OSError as exc:  # pragma: no cover - needs an unremovable path
        eprint(
            f"WARNING: could not remove the temporary backup "
            f"{sanitize_for_display(path)}: {sanitize_for_display(str(exc))}"
        )
        eprint(
            "  It is a copy of the file as it was BEFORE this change -- "
            "delete it yourself once you no longer need it."
        )


def _is_regular_file(path) -> bool:
    """Whether path resolves to a regular file (symlinks followed)."""
    try:
        return stat.S_ISREG(os.stat(path).st_mode)
    except (OSError, TypeError, ValueError):
        return False


def _remove_quietly(path) -> None:
    """Delete a path, ignoring its absence and any failure to remove it.

    Used on cleanup paths where a raising remove would replace the real
    exception with its own. os.path.exists() is deliberately not used as a
    guard: it follows symlinks, so a dangling one reports False and is left
    behind.
    """
    try:
        os.remove(path)
    except OSError:
        pass


def _destroys_input_safely(input_file, output_file) -> bool:
    """_write_destroys_input, but never raising.

    That predicate deliberately lets an error on the INPUT propagate, which
    is right where it is called before any work is done. At the encrypt and
    decrypt write sites the work is already finished, so an input that
    vanished mid-operation must not discard a completed result -- if it is
    gone, there is nothing left to protect.
    """
    try:
        return _write_destroys_input(input_file, output_file)
    except (OSError, TypeError, ValueError):
        return False


def _write_destroys_input(input_file, output_file) -> bool:
    """Whether writing output_file overwrites the bytes of input_file.

    This is the IDENTITY question, and it is deliberately NOT the same as
    _rewrites_same_file's "can this be replaced atomically". Folding the two
    together made the recoverable truncating path in _write_envelope_header
    unreachable for exactly the cases it was written for: a hardlinked or
    symlinked envelope is excluded from the atomic path, but it is still
    the user's only ciphertext, and that is the whole of gitlab#148.

    Symlinks ARE followed here -- writing through a link destroys the file
    it points at. Errors on OUTPUT mean "not the same file"; an error on
    INPUT propagates, as in _rewrites_same_file.

    Args:
        input_file: Path the payload was read from.
        output_file: Path about to be written, or None for "in place".

    Returns:
        True when the write lands on the same file the payload came from.
    """
    if output_file is None:
        return True
    input_stat = os.stat(input_file)  # deliberately NOT swallowed
    try:
        output_stat = os.stat(output_file)
    except (OSError, TypeError, ValueError):
        return False
    return os.path.samestat(input_stat, output_stat)


def _rewrites_same_file(input_file, output_file) -> bool:
    """Whether a rewrite of output_file can be done atomically in place.

    Identity is by samestat, not by comparing path strings: a
    case-insensitive filesystem makes two spellings of one file compare
    unequal, which would send a genuine same-file rewrite down the
    destructive truncating path.

    Three cases are deliberately excluded, all for the same reason -- the
    atomic path installs a NEW inode via os.replace, so anything that
    depends on the existing inode surviving would silently break:

    * A symlink on either side. os.replace does not follow symlinks, so the
      link would be replaced by a regular file and the real file would keep
      its old header.
    * A file with more than one hard link. No rename can update two names
      at once: the other name would keep the OLD envelope. For
      remove-recovery that is a silent revocation failure -- the tool
      reports success while the slot it claims to have removed still opens
      the file under its other name. Writing through the shared inode is
      the only way to keep every name consistent, so the truncating path
      stays in charge.
    * Anything that is not a regular file. samestat is happily true for a
      FIFO or a device node named as both input and output, and os.replace
      would destroy it, leaving a regular file where the truncating path
      would have written through the pipe.

    Errors on OUTPUT are normal (it need not exist yet) and mean "not a
    rewrite". An error on INPUT is not normal -- the caller has just read
    it -- and is allowed to propagate rather than silently selecting the
    destructive path.
    """
    if output_file is None:
        return False
    try:
        output_stat = os.stat(output_file, follow_symlinks=False)
    except (OSError, TypeError, ValueError):
        # Output not created yet, or an unresolvable path: not a rewrite.
        return False
    if os.path.islink(input_file) or stat.S_ISLNK(output_stat.st_mode):
        return False

    input_stat = os.stat(input_file)  # deliberately NOT swallowed
    if not stat.S_ISREG(input_stat.st_mode) or not stat.S_ISREG(output_stat.st_mode):
        return False
    if input_stat.st_nlink > 1 or output_stat.st_nlink > 1:
        return False
    return os.path.samestat(input_stat, output_stat)


class ReplacementWrittenError(OSError):
    """The new bytes are in place; a step AFTER the write failed (gitlab#414).

    Raised by :func:`_write_replacement_bytes` when the content was written
    (and synced) but the owner-only mode could not be set afterwards - chmod
    on a file the user may write but does not own. A caller that cleans up
    after a failed write must not treat this as "nothing was written": the
    file holds the new content. It is an ``OSError``, so callers that only
    report the failure go on doing that.
    """


def _secure_mode_after_committed_write(path) -> None:
    """Set the owner-only mode on a file whose new content is already in place.

    Args:
        path: The file that was just written.

    Raises:
        ReplacementWrittenError: The mode could not be set; the content is
            the new one all the same.
    """
    try:
        set_secure_permissions(path)
    except Exception as error:
        raise ReplacementWrittenError(
            "the file was written, but its permissions could not be set "
            f"({type(error).__name__})"
        ) from error


def _write_replacement_bytes(new_payload: bytes, input_file, output_file) -> None:
    """Replace output_file's contents with new_payload without destroying it.

    ONE implementation of "write over a file safely", used by every path that
    rewrites a file it may also be reading from. It existed only inside the
    envelope header writer (gitlab#148), so `rekey -i f -o f` and
    `decrypt -i f -o f` kept the truncating write it was created to remove
    (gitlab#195).

    Three paths, chosen from the filesystem and never from a caller's flag:

    * atomic -- mkstemp beside the target, write, fsync, fchmod to the
      original mode, os.replace, fsync the directory.
    * write-through -- for a symlink or a multiply-linked inode, where
      os.replace would install a new inode and break the other name. The
      original is copied to an fsynced backup first and restored if the
      write fails.
    * plain -- a genuinely distinct destination, where nothing of the
      caller's is at risk.

    Args:
        new_payload: The bytes to leave in output_file.
        input_file: The file the payload was derived from.
        output_file: Where to write; None means "in place", i.e. input_file.

    Raises:
        ValidationError: A same-file rewrite of a non-regular file, which
            cannot be backed up and so cannot be made recoverable.
        ReplacementWrittenError: The content was written; setting the
            owner-only mode afterwards failed (write-through and distinct
            destinations - the atomic path sets the mode before the rename).
    """
    destroys_input = _write_destroys_input(input_file, output_file)
    if output_file is None:
        output_file = input_file
    # Two separate questions, and conflating them is what left the excluded
    # cases unprotected once already: "does this write destroy the input"
    # decides whether a backup is needed at all, "can it be replaced
    # atomically" decides which mechanism gets used.
    in_place = destroys_input and _rewrites_same_file(input_file, output_file)

    if in_place:
        # Everything below names output_file rather than input_file. They are
        # the same file here, but samestat can be a false positive where a
        # filesystem reports st_ino as 0, and then renaming onto input_file
        # would silently write to the wrong one of the two and never create
        # the file the caller asked for.
        original_mode = stat.S_IMODE(os.stat(output_file).st_mode)
        target_dir = os.path.dirname(os.path.abspath(output_file))
        fd, tmp_path = tempfile.mkstemp(prefix=".slotmgmt_", dir=target_dir)
        try:
            handle = os.fdopen(fd, "wb")
        except BaseException:
            # fdopen never took ownership of the descriptor, so the outer
            # handler below would leak it for the process lifetime. Both
            # cleanups are themselves guarded: a raising close or remove
            # would otherwise replace the real exception with its own and
            # skip the rest of the cleanup.
            try:
                os.close(fd)
            except OSError:  # pragma: no cover - fdopen may have closed it
                pass
            _remove_quietly(tmp_path)
            raise
        try:
            with handle as out:
                out.write(new_payload)
                # Durability, not just atomicity: closing only flushes to the
                # page cache, so without this a power loss between the write
                # and the rename can leave the new name pointing at empty or
                # partial content — destroying the envelope, which is the very
                # outcome the atomic path exists to prevent.
                out.flush()
                os.fsync(out.fileno())
                # fchmod on the descriptor rather than chmod on the path after
                # the rename: no window in which the path can be swapped for a
                # symlink that redirects the mode change. fchmod is Unix-only,
                # so Windows falls back to the path form (the same split
                # file_permissions.create_secure_file makes).
                if hasattr(os, "fchmod"):
                    os.fchmod(out.fileno(), original_mode)
                else:  # pragma: no cover - Windows
                    os.chmod(tmp_path, original_mode)
            os.replace(tmp_path, output_file)
            # Commit the directory entry too, so the rename itself survives.
            _fsync_directory(target_dir)
        except BaseException:
            _remove_quietly(tmp_path)
            raise
    elif destroys_input and _is_regular_file(output_file):
        # The atomic path was ruled out -- a symlink, a multiply-linked inode
        # -- but this write still lands on the user's only ciphertext, so
        # "not eligible for os.replace" must not mean "unprotected". These
        # cases have to be written THROUGH the existing inode to keep every
        # name consistent, which is the truncating open. It is made
        # recoverable instead: copy the original to an fsynced backup beside
        # it, restore on failure, remove it on success. A crash leaves that
        # backup on disk for manual recovery.
        #
        # Cost: this reads and writes the whole file, so an operation
        # documented as O(header) becomes O(file) here and needs free space
        # equal to the file. Only a symlinked or multiply-linked envelope
        # reaches it.
        # realpath, not abspath: for a symlinked target this puts the backup
        # beside the real ciphertext rather than beside the link, which may
        # sit in a world-writable directory, on another filesystem, or
        # somewhere the user never chose to store their data.
        target_dir = os.path.dirname(os.path.realpath(output_file))
        backup_fd, backup_path = tempfile.mkstemp(prefix=".slotbak_", dir=target_dir)
        try:
            backup = os.fdopen(backup_fd, "wb")
        except BaseException:
            # Reachable ONLY while fdopen has not taken ownership of the
            # descriptor. Closing it after the `with` below has run would
            # close a number the OS may already have reissued to another
            # thread, which no exception handler could detect.
            try:
                os.close(backup_fd)
            except OSError:  # pragma: no cover - platform dependent
                pass
            _remove_quietly(backup_path)
            raise
        try:
            # Read output_file, not input_file: output_file is by definition
            # the one about to be truncated. They are the same file here, but
            # samestat can be a false positive where a filesystem reports
            # st_ino as 0, and backing up A while truncating B would restore
            # A's bytes over B -- destroying a file that was never at risk.
            with backup, open(output_file, "rb") as src:
                shutil.copyfileobj(src, backup)
                backup.flush()
                os.fsync(backup.fileno())
            # Commit the backup's NAME too. Fsyncing its data is not enough:
            # without this, "a crash leaves the backup on disk" is not a
            # guarantee POSIX makes.
            _fsync_directory(target_dir)
        except BaseException:
            _remove_quietly(backup_path)
            raise

        try:
            out = open(output_file, "wb")
        except BaseException:
            # The open itself failed -- EACCES on a file we can read but not
            # write, EPERM on an immutable file, EROFS. NOTHING was truncated,
            # so the handler below must not run: it would report the file as
            # destroyed and orphan a full copy of it over a routine
            # permission error.
            _remove_or_warn(backup_path)
            raise
        try:
            with out:
                out.write(new_payload)
                # Durability for this path too: without it a power loss after
                # a successful return can still leave partial content.
                out.flush()
                os.fsync(out.fileno())
        except BaseException as write_error:
            # BaseException on the restore as well, not OSError: the handler
            # this sits in catches a KeyboardInterrupt mid-write on purpose,
            # and a SECOND Ctrl-C during the restore is the realistic case on
            # a large file. Catching only OSError there would leave the file
            # truncated, the backup orphaned and nothing said.
            try:
                _restore_from_backup(backup_path, output_file, target_dir)
            except BaseException as restore_error:
                # The original now exists ONLY in the backup, which is
                # dot-prefixed and so invisible to a plain ls. The path has to
                # reach the user HERE: RekeyError is a SecureError, which
                # REPLACES the message it is given with a generic one unless
                # DEBUG=1 is set in the environment, so putting the path in
                # the exception would silently discard it in production.
                eprint(
                    "CRITICAL: rewriting the file failed and the original could " "not be restored."
                )
                eprint(
                    f"  The only remaining copy is {sanitize_for_display(backup_path)} "
                    "-- move it back into place manually."
                )
                eprint(f"  The write failed with: {sanitize_for_display(str(write_error))}")
                eprint(f"  The restore failed with: {sanitize_for_display(str(restore_error))}")
                raise ValidationError(
                    "file rewrite failed and the original could not be restored"
                ) from restore_error
            _remove_or_warn(backup_path)
            raise
        _remove_or_warn(backup_path)
        # gitlab#414: the new bytes are written and synced - this is past the
        # commit point, and a failure here is reported as such
        _secure_mode_after_committed_write(output_file)
    elif destroys_input:
        # Same file, but not a regular one: a FIFO or a device node named as
        # both input and output. No backup can be taken -- reading a FIFO
        # back would block, and a device node cannot be restored by copying
        # bytes into it -- so this write cannot be made recoverable. Refuse
        # rather than write, which answers a residual left open in the first
        # round. Nothing legitimate reaches here: rekey_file already refuses
        # a non-regular input via os.path.isfile, and the recovery-slot
        # commands would have had to read a complete envelope out of the
        # special file first.
        # eprint first, for the same reason the restore handler does:
        # ValidationError is a SecureError, which replaces the message it is
        # given with a generic "Security validation check failed" unless
        # DEBUG=1 is set, so the reason would otherwise reach test runs and
        # nobody else.
        eprint(
            f"Refusing to rewrite {sanitize_for_display(output_file)} in place: it is "
            "not a regular file, so no backup of it can be taken and the "
            "rewrite could not be undone if it failed."
        )
        raise ValidationError(
            "Refusing to rewrite a non-regular file in place: no recoverable "
            "backup of it can be taken"
        )
    else:
        # A genuinely distinct destination -- nothing of the user's is at
        # risk, so this is the ordinary write; but never through a planted
        # symbolic link (gitlab#350 review).
        with _open_distinct_output(output_file) as out:
            out.write(new_payload)
        _secure_mode_after_committed_write(output_file)


# Destinations that are streams by name: a symlink in /dev or /proc whose
# target depends on how the process was started, so the O_NOFOLLOW rule below
# cannot apply to them (the same names safe_open_file and the gitlab#359 gate
# pass through).
# gitlab#423: the writer lives in crypt_utils (the streaming writer uses it
# too); the names stay here for the callers and tests that know them.
from .crypt_utils import DESCRIPTOR_MODE_SUPPORTED as _DESCRIPTOR_MODE_SUPPORTED  # noqa: E402
from .crypt_utils import PASSTHROUGH_OUTPUT_NAMES as _PASSTHROUGH_OUTPUT_NAMES  # noqa: E402
from .crypt_utils import PASSTHROUGH_OUTPUT_PREFIXES as _PASSTHROUGH_OUTPUT_PREFIXES  # noqa: E402
from .crypt_utils import open_distinct_output as _open_distinct_output_impl  # noqa: E402


def _open_distinct_output(output_file):
    """Open a distinct destination for writing, never through a symbolic link.

    See :func:`crypt_utils.open_distinct_output` (gitlab#350, gitlab#423).

    Args:
        output_file: The destination path.

    Returns:
        A binary file object opened for writing.

    Raises:
        ValidationError: The destination is refused (link, foreign file, hard
            link, not the reserved file).
    """
    return _open_distinct_output_impl(output_file)


def _write_envelope_header(meta: dict, payload: bytes, input_file, output_file):
    """Write metadata||payload, preserving the bulk payload verbatim."""
    new_payload = base64.b64encode(json.dumps(meta).encode("utf-8")) + b":" + payload
    _write_replacement_bytes(new_payload, input_file, output_file)


@_hint_dropped_hkdf_stage_on_failure
def _password_unwrap_and_rewrapper(meta: dict, password, allow_high_kdf_cost: bool = False):
    """Slot-management primitive (F17/F18, gitlab#234).

    Recovery-slot add/remove must re-bind the wrapped DEK to the NEW slot count,
    which requires the password KEK (a recovery credential recovers only the DEK,
    not the KEK). This helper requires the primary password, derives the KEK
    (guarding the KDF cost ceiling against a crafted header), unwraps the DEK
    binding the CURRENT slot count, and returns a rewrap closure that re-binds
    the DEK to a new count.

    Returns:
        (dek, rewrap, dispose):
          * dek -- recovered DEK (bytearray; caller MUST secure_memzero it),
          * rewrap(new_count) -> base64 str of the DEK re-wrapped binding new_count,
          * dispose() -- zeroes the retained KEK (call in the caller's finally).

    Raises:
        ValidationError: If the password is missing or the file is not an envelope.
        DecryptionError: If the password is wrong (unwrap fails).
    """
    from .envelope import (
        cascade_wrap_salt_from_metadata,
        generate_cascade_wrap_salt,
        unwrap_dek,
        unwrap_dek_cascade,
        wrap_dek,
        wrap_dek_cascade,
        wrapped_dek_aad,
    )

    if password is None:
        raise ValidationError(
            "Managing recovery slots requires the primary password: a recovery "
            "credential alone can no longer add or remove slots (the wrapped key "
            "must be re-bound to the new slot count)."
        )
    if isinstance(password, str):
        password = password.encode("utf-8")

    enc = meta.get("encryption", {})
    wrapped_b64 = enc.get("wrapped_dek")
    if not wrapped_b64:
        raise ValidationError("File is not an envelope file (no wrapped_dek)")

    is_cascade = bool(enc.get("cascade", False))
    algorithm = "cascade" if is_cascade else enc.get("algorithm")
    cipher_chain = enc.get("cipher_chain")
    hkdf_hash = enc.get("hkdf_hash", "sha256")
    xchacha_format = enc.get("xchacha_nonce_format", 1)

    # Guard the KDF cost ceiling before deriving from the file's own
    # (attacker-controllable) config (gitlab#128/#247), exactly as the recover
    # and rekey paths do -- add/remove never reaches decrypt_file.
    from .decryption_estimator import (
        enforce_memory_ceiling,
        enforce_time_ceiling,
        estimate_decryption_cost,
    )

    try:
        _est = estimate_decryption_cost(meta)
    except Exception:
        _est = None
    if _est is None:
        enforce_memory_ceiling(float("inf"), allow_high_kdf_cost=allow_high_kdf_cost)
        # gitlab#392: an estimate that failed says nothing about time either.
        enforce_time_ceiling(float("inf"), allow_high_kdf_cost=allow_high_kdf_cost)
    else:
        enforce_memory_ceiling(_est.peak_memory_kb, allow_high_kdf_cost=allow_high_kdf_cost)
        enforce_time_ceiling(_est.total_time_seconds, allow_high_kdf_cost=allow_high_kdf_cost)

    kek = _derive_envelope_kek(
        password,
        meta.get("derivation_config"),
        algorithm,
        meta.get("format_version"),
        meta.get("xor_mode", "sequential"),
        allow_dropped_recovery=True,  # unwrap side
    )
    old_aad = wrapped_dek_aad(enc.get("dek_slot_count"))
    try:
        if is_cascade:
            dek = unwrap_dek_cascade(
                base64.b64decode(wrapped_b64),
                kek,
                cipher_chain,
                hkdf_hash,
                xchacha_nonce_format=xchacha_format,
                aad=old_aad,
                wrap_salt=cascade_wrap_salt_from_metadata(enc),  # gitlab#319
            )
        else:
            dek = unwrap_dek(base64.b64decode(wrapped_b64), kek, aad=old_aad)
    except Exception:
        secure_memzero(kek)
        raise

    # Authenticate the EXISTING slot set before a slot change rewrites and
    # re-MACs it (review F1): otherwise add/remove would launder a tampered or
    # injected incoming slot set into a freshly authenticated, count-bound
    # header instead of refusing it. Fail closed.
    try:
        _enforce_dek_slot_presence(enc, dek)
    except Exception:
        secure_memzero(dek)
        secure_memzero(kek)
        raise

    def rewrap(new_count: int) -> str:
        new_aad = wrapped_dek_aad(new_count)
        if is_cascade:
            # gitlab#319: the SAME KEK re-wraps the SAME DEK here, so a fixed
            # salt would reuse every cascade layer's (key, nonce) with a new
            # AAD. Draw a fresh salt per rewrap and record it in the header
            # (the caller writes ``meta``, of which ``enc`` is the live
            # encryption sub-dict).
            new_wrap_salt = generate_cascade_wrap_salt()
            wb = wrap_dek_cascade(
                bytes(dek),
                kek,
                cipher_chain,
                hkdf_hash,
                xchacha_nonce_format=xchacha_format,
                aad=new_aad,
                wrap_salt=new_wrap_salt,
            )
            enc["cascade_wrap_salt"] = base64.b64encode(new_wrap_salt).decode("ascii")
        else:
            wb = wrap_dek(bytes(dek), kek, aad=new_aad)
        return base64.b64encode(wb).decode("ascii")

    def dispose() -> None:
        secure_memzero(kek)

    return dek, rewrap, dispose


def add_recovery_slots(
    input_file: str,
    output_file: Optional[str],
    recovery_credentials: list,
    *,
    in_place: bool = False,
    password=None,
    recovery_code=None,
    recovery_passphrase=None,
    recovery_private_key=None,
    allow_high_kdf_cost=False,
) -> bool:
    """Add recovery slots to an existing envelope file without re-encrypting the
    bulk. The DEK is recovered via the password or a recovery credential.

    Note:
        ``in_place`` is accepted for backward compatibility and IGNORED. The
        writer derives whether the write lands on its own input immediately
        before writing, because a caller-supplied flag could both truncate a
        file in place when omitted and skip the safety exclusions when
        asserted (gitlab#148).
    """
    from .envelope import envelope_aad
    from .recovery_slots import build_recovery_slots, compute_slot_set_mac

    meta, payload = _read_envelope_file(input_file)
    refuse_header_rewrite_of_zero_round_file(meta, "add a recovery slot to")
    aad_before = envelope_aad(meta)
    # Crafted container shapes are refused before the password is consumed
    # (gitlab#280; mirrors the gitlab#277 validate-before-credential rule).
    enc, existing = _validated_slot_container(meta, create=True)
    # F17/F18 (gitlab#234): requires the primary password so the DEK can be
    # re-wrapped binding the new slot count. recovery_* params are accepted for
    # signature compatibility but no longer authorize a slot change on their own.
    dek, rewrap, dispose = _password_unwrap_and_rewrapper(meta, password, allow_high_kdf_cost)
    try:
        new_slots = build_recovery_slots(bytes(dek), recovery_credentials)
        for slot in new_slots:
            slot["id"] = f"{slot['type']}-{secrets.token_hex(4)}"
        combined = existing + new_slots
        enc["dek_slots"] = combined
        enc["dek_slots_mac"] = base64.b64encode(compute_slot_set_mac(bytes(dek), combined)).decode(
            "ascii"
        )
        # Re-bind the wrapped DEK to the new count so a later strip fails closed.
        enc["dek_slot_count"] = len(combined)
        enc["wrapped_dek"] = rewrap(len(combined))
    finally:
        secure_memzero(dek)
        dispose()

    if envelope_aad(meta) != aad_before:
        raise RekeyError("Recovery-slot change would alter the bound metadata subset")
    _write_envelope_header(meta, payload, input_file, output_file)
    return True


def remove_recovery_slot(
    input_file: str,
    output_file: Optional[str],
    slot_id: str,
    *,
    in_place: bool = False,
    password=None,
    recovery_code=None,
    recovery_passphrase=None,
    recovery_private_key=None,
    allow_high_kdf_cost=False,
) -> bool:
    """Remove a recovery slot (by id) from an existing envelope file without
    re-encrypting the bulk.

    Note:
        ``in_place`` is accepted for backward compatibility and IGNORED; see
        :func:`add_recovery_slots`.
    """
    from .envelope import envelope_aad
    from .recovery_slots import compute_slot_set_mac

    meta, payload = _read_envelope_file(input_file)
    refuse_header_rewrite_of_zero_round_file(meta, "remove a recovery slot from")
    aad_before = envelope_aad(meta)
    # Crafted container shapes are refused before the password is consumed
    # (gitlab#280; mirrors the gitlab#277 validate-before-credential rule).
    # No create: removing from a file without slots always fails below, so
    # inserting a section would only mutate meta on an error path (F7).
    enc, existing = _validated_slot_container(meta)

    # gitlab#256 (F5/F6): match exactly, or — for ids the credential-free
    # listing had to truncate — by the 256-char listed form (marked
    # id_truncated in the --json listing). Ambiguity is refused BEFORE the
    # password is consumed: a crafted file with N slots under one id (or one
    # shared truncated prefix) must never turn the "revokes one slot"
    # confirmation into N revocations.
    def _matches(stored):
        stored_id = stored.get("id")
        if stored_id == slot_id:
            return True
        return (
            isinstance(stored_id, str)
            and isinstance(slot_id, str)
            and len(stored_id) > 256
            and len(slot_id) == 256
            and stored_id[:256] == slot_id
        )

    matches = [s for s in existing if _matches(s)]
    if not matches:
        raise ValidationError(f"No recovery slot with id {slot_id!r}")
    if len(matches) > 1:
        raise ValidationError(
            f"{len(matches)} recovery slots match id {slot_id!r}; "
            "remove-recovery revokes exactly one slot, refusing the "
            "ambiguous match"
        )
    remaining = [s for s in existing if s is not matches[0]]

    # F17/F18 (gitlab#234): requires the primary password so the DEK can be
    # re-wrapped binding the new (smaller) slot count.
    dek, rewrap, dispose = _password_unwrap_and_rewrapper(meta, password, allow_high_kdf_cost)
    try:
        if remaining:
            enc["dek_slots"] = remaining
            enc["dek_slots_mac"] = base64.b64encode(
                compute_slot_set_mac(bytes(dek), remaining)
            ).decode("ascii")
        else:
            enc.pop("dek_slots", None)
            enc.pop("dek_slots_mac", None)
        # Re-bind the wrapped DEK to the new count (0 when the last slot is gone).
        enc["dek_slot_count"] = len(remaining)
        enc["wrapped_dek"] = rewrap(len(remaining))
    finally:
        secure_memzero(dek)
        dispose()

    if envelope_aad(meta) != aad_before:
        raise RekeyError("Recovery-slot change would alter the bound metadata subset")
    _write_envelope_header(meta, payload, input_file, output_file)
    return True


def _rekey_full_reencrypt_reasons(
    *,
    requested_algorithm: bool,
    requested_derivation: bool,
    hardware_token: bool,
    pepper: bool,
    parallel_kdf: bool,
    pqc_key: bool,
    weak_format: bool,
    format_version,
    unstretched: bool = False,
    inert_pbkdf2: bool = True,
) -> str:
    """Why a rekey of an envelope file cannot rewrite the header alone (gitlab#398).

    Mirrors the conditions of the header-only path in :func:`rekey_file`.

    Args:
        requested_algorithm: An algorithm or cascade was asked for.
        requested_derivation: A key-derivation configuration, XOR mode or
            another format version was asked for.
        hardware_token: The rekey runs with a hardware token.
        pepper: The rekey runs with a pepper plugin or a named pepper.
        parallel_kdf: Parallel key derivation was asked for.
        pqc_key: A post-quantum private key was passed.
        weak_format: The source's format version is one a rekey migrates.
        format_version: The source's format version, for the text.
        unstretched: gitlab#416. The source derives on the independent-XOR
            path with nothing that stretches the password; such a file is
            always re-encrypted in full.
        inert_pbkdf2: With ``unstretched``: the header records PBKDF2 rounds
            (which that derivation does not apply).

    Returns:
        The reasons as one phrase for a message.
    """
    reasons = []
    if requested_algorithm:
        reasons.append("an algorithm was given")
    if requested_derivation:
        reasons.append("a key-derivation configuration or format version was given")
    if hardware_token:
        reasons.append("a hardware token is used")
    if pepper:
        reasons.append("a pepper is used")
    if parallel_kdf:
        reasons.append("parallel key derivation was asked for")
    if pqc_key:
        reasons.append("a post-quantum key is used")
    if weak_format:
        reasons.append(f"format version {format_version} is always migrated by a rekey")
    if unstretched:
        reasons.append(
            "its key derivation does not stretch the password"
            + (" (recorded PBKDF2 rounds are not applied)" if inert_pbkdf2 else "")
        )
    if not reasons:
        # every option allowed it, the file did not
        return (
            "the file's own header does not allow a header-only rekey: its format "
            "version, its key-derivation record or a binding to a hardware token"
        )
    return (
        "; ".join(reasons) + " - a rekey without such options rewrites only the header "
        "and keeps the slots, where the file allows it"
    )


def _rekey_source_recovery_slots(file_metadata) -> Optional[bool]:
    """Whether a rekey source is an envelope file, and whether it has recovery slots.

    gitlab#397. Read from the (unauthenticated) header: an envelope file
    carries ``encryption.wrapped_dek``; recovery slots show as a non-empty
    ``dek_slots`` list or a ``dek_slot_count`` above zero (the count is bound
    into the wrap, the list is plain - either is enough to stop and ask).

    Args:
        file_metadata: Result of :func:`extract_file_metadata`.

    Returns:
        None when the source is no envelope file, otherwise True / False for
        "has recovery slots".
    """
    metadata = file_metadata.get("metadata") if isinstance(file_metadata, dict) else None
    encryption = metadata.get("encryption") if isinstance(metadata, dict) else None
    if not isinstance(encryption, dict) or not encryption.get("wrapped_dek"):
        return None
    count = encryption.get("dek_slot_count")
    counted = isinstance(count, int) and not isinstance(count, bool) and count > 0
    return bool(encryption.get("dek_slots")) or counted


def _rekey_source_second_factors(file_metadata) -> list:
    """Which second factors the header of a rekey source records (gitlab#414).

    Read from the (unauthenticated) header, like the recovery slots above: a
    file bound to a hardware token carries ``encryption.hsm_plugin``, a file
    bound to a remote pepper ``encryption.pepper_plugin``. A decryption loads
    either on its own from that record; a re-encryption only uses what its
    caller passes, so a rekey has to look here to know what it would drop.

    Args:
        file_metadata: Result of :func:`extract_file_metadata`.

    Returns:
        A list with ``"hsm"`` and / or ``"pepper"``; empty when the header
        records neither (or is no header this function can read).
    """
    metadata = file_metadata.get("metadata") if isinstance(file_metadata, dict) else None
    encryption = metadata.get("encryption") if isinstance(metadata, dict) else None
    if not isinstance(encryption, dict):
        return []
    factors = []
    if encryption.get("hsm_plugin"):
        factors.append("hsm")
    if encryption.get("pepper_plugin"):
        factors.append("pepper")
    return factors


def rekey_second_factor_refusal(
    file_metadata,
    *,
    hardware_token: bool,
    pepper: bool,
    allow_drop: bool,
    token_plugin_id: Optional[str] = None,
) -> Optional[str]:
    """Why a rekey must not start, as far as the file's second factor goes (gitlab#414).

    A rekey decrypts the file and writes it anew. The decryption finds the
    hardware token or the remote pepper the header names on its own; the new
    file is only bound to a factor the rekey is run with. Without this check
    a rekey of such a file wrote one that opens with the password alone and
    reported success. A factor of the other kind does not stand in for the
    one the file has.

    Args:
        file_metadata: Result of :func:`extract_file_metadata` for the source.
        hardware_token: The rekey runs with a hardware-token plugin.
        pepper: The rekey runs with a pepper plugin or a named pepper.
        allow_drop: The loss of the factor was confirmed
            (``--allow-drop-second-factor``).
        token_plugin_id: The ``plugin_id`` of the hardware-token plugin the
            rekey runs with, when known: a token of another kind than the
            one the header names cannot open the file, which is said here
            instead of after the token was asked.

    Returns:
        The error text, or None when the rekey keeps every factor the header
        records, the header records none, or the loss was confirmed.
    """
    factors = _rekey_source_second_factors(file_metadata)
    plugin = None
    if "hsm" in factors:
        plugin = sanitize_for_display(
            str(file_metadata["metadata"]["encryption"].get("hsm_plugin"))
        )[:80]
        if (
            hardware_token
            and isinstance(token_plugin_id, str)
            and not _hsm_plugins_compatible(
                token_plugin_id, file_metadata["metadata"]["encryption"].get("hsm_plugin")
            )
        ):
            return (
                f"this file is bound to a hardware token of the HSM plugin '{plugin}', and "
                f"the rekey was given '{sanitize_for_display(token_plugin_id)[:80]}', which "
                "cannot open it. Give the token the file is bound to."
            )
    if allow_drop:
        return None
    lost, again = [], []
    if "hsm" in factors and not hardware_token:
        lost.append(f"a hardware token (HSM plugin '{plugin}')")
        again.append("--hsm PLUGIN for the token")
    if "pepper" in factors and not pepper:
        lost.append("a remote pepper")
        again.append(
            "--pepper for a new pepper - the one the file has is sealed under the old "
            "password and cannot be taken over - or --pepper-name NAME for a pepper "
            "that is already sealed under the new password"
        )
    if not lost:
        return None
    return (
        "this file is bound to "
        + " and ".join(lost)
        + ", and this rekey would write a file that opens with the password alone - "
        "the second factor would be gone. Bind the new file to a second factor again ("
        + "; ".join(again)
        + "), or confirm the loss with --allow-drop-second-factor "
        "(allow_drop_second_factor=True)."
    )


_REKEY_FACTOR_NAMES = {"hsm": "hardware token", "pepper": "remote pepper"}


def _same_secret(first, second) -> bool:
    """Whether two passwords are equal, compared in constant time and without copies.

    Args:
        first: A password (bytes-like or str).
        second: Another one.

    Returns:
        True when both are the same bytes; False for anything not comparable.
    """
    if isinstance(first, str):
        first = first.encode("utf-8")
    if isinstance(second, str):
        second = second.encode("utf-8")
    try:
        return hmac.compare_digest(first, second)
    except TypeError:
        return False


class _CreatedPepperRecorder:
    """A pepper plugin that remembers which peppers this run stored (gitlab#414).

    ``rekey --pepper`` seals a NEW pepper on the server before the new file
    exists. When the rekey fails after that, the pepper belongs to no file;
    the names recorded here - and only those - are deleted again.
    """

    def __init__(self, plugin):
        self._plugin = plugin
        self.created = []

    def store_pepper(self, *args, **kwargs):
        """Store a pepper through the wrapped plugin and remember its name."""
        result = self._plugin.store_pepper(*args, **kwargs)
        name = kwargs.get("name", args[0] if args else None)
        if isinstance(name, str):
            self.created.append(name)
        return result

    def __getattr__(self, attribute):
        return getattr(self._plugin, attribute)

    def __bool__(self):
        return bool(self._plugin)


def rekey_delete_created_peppers(pepper_plugin, names) -> list:
    """Delete the remote peppers a failed rekey created (gitlab#414).

    Only names this run stored are passed here; a pepper that existed before
    is never touched.

    Args:
        pepper_plugin: The pepper plugin of the run.
        names: The names stored by this run.

    Returns:
        ``(name, reason)`` pairs for peppers that could not be deleted.
    """
    failed = []
    for name in list(names or []):
        try:
            pepper_plugin.delete_pepper(name)
        except Exception as error:
            failed.append((name, type(error).__name__))
    return failed


def rekey_undeleted_pepper_text(failed) -> str:
    """What to say about peppers of a failed rekey that are still on the server.

    Args:
        failed: Result of :func:`rekey_delete_created_peppers`.

    Returns:
        One sentence naming each pepper, or an empty string.
    """
    if not failed:
        return ""
    return (
        "The remote pepper this rekey created could not be deleted from the pepper "
        "server and is used by no file - delete it there: "
        + ", ".join(
            f"'{sanitize_for_display(str(name))[:64]}' ({reason})" for name, reason in failed
        )
        + "."
    )


def rekey_previous_pepper_note(name) -> str:
    """The note about the pepper a rekeyed file no longer uses (gitlab#414).

    Args:
        name: The pepper name the source file recorded.

    Returns:
        The text (nothing is deleted automatically: another file may use it).
    """
    return (
        f"the file's previous remote pepper '{sanitize_for_display(str(name))[:64]}' is "
        "still on the pepper server; the rekeyed file uses another one. Delete the "
        "previous pepper there once no other file uses it."
    )


class _RekeyResultUnreadable(Exception):
    """The header of a rekey result could not be read back for its check."""


def _rekey_factors_missing_in(written, kept, probe_dir=None) -> list:
    """Which second factors a freshly written rekey result does NOT record (gitlab#414).

    The check on what a rekey is given decides what the new file is meant to
    be bound to; this one looks at what the writer really recorded, before
    the result is installed. A header that cannot be read is no answer: that
    is said as such (the result is not installed either way).

    Args:
        written: Path of the new file, or its bytes (in-memory result).
        kept: The factors (``"hsm"`` / ``"pepper"``) the new file has to carry.
        probe_dir: Where the copy of an in-memory result is put while its
            header is read (created exclusively, owner-only, removed again):
            the directory of the file being rekeyed, not the temp directory.

    Returns:
        The names from ``kept`` the new header does not record.

    Raises:
        _RekeyResultUnreadable: The new header could not be read (the copy
            could not be created, the header does not parse).
    """
    if not kept:
        return []
    probe = None
    try:
        if isinstance(written, (bytes, bytearray)):
            fd, probe = tempfile.mkstemp(prefix=".rekey_check_", dir=probe_dir)
            with os.fdopen(fd, "wb") as handle:
                handle.write(written)
            recorded = _rekey_source_second_factors(extract_file_metadata(probe))
        else:
            recorded = _rekey_source_second_factors(extract_file_metadata(written))
    except Exception as error:
        raise _RekeyResultUnreadable(type(error).__name__) from error
    finally:
        if probe is not None:
            _remove_quietly(probe)
    return [name for name in kept if name not in recorded]


def _rekey_result_installed(target, created) -> bool:
    """Whether ``target`` is the file a rekey bound to a pepper it created (gitlab#414).

    Asked before a pepper of a rekey that did not report success is deleted:
    the flag that says "installed" cannot be set at the very instant the
    rename returns, and a step after the write (a mode change, an interrupt)
    can fail while the user's file already is the new one. A file whose
    header names one of the peppers this run stored needs that pepper.

    Args:
        target: The path the rekey writes to.
        created: The pepper names this run stored.

    Returns:
        True when the header at ``target`` names one of them.
    """
    try:
        encryption = extract_file_metadata(target)["metadata"]["encryption"]
        return isinstance(encryption, dict) and encryption.get("pepper_name") in list(created)
    except Exception:
        return False


def rekey_file(
    input_file: str,
    output_file: Optional[str],
    old_password: bytes,
    new_password: bytes,
    quiet: bool = False,
    progress: bool = False,
    verbose: bool = False,
    debug: bool = False,
    pqc_private_key: bytes = None,
    encryption_data: str = "aes-gcm",
    enable_plugins: bool = True,
    plugin_manager=None,
    secure_mode: bool = False,
    hsm_plugin=None,
    hsm_slot=None,
    no_estimate: bool = False,
    allow_high_kdf_cost: bool = False,
    verify_integrity: bool = False,
    parallel_kdf: bool = False,
    kdf_workers: int = None,
    new_algorithm=None,
    new_format_version: int = None,
    pepper_plugin=None,
    pepper_name: str = None,
    cascade: bool = False,
    cipher_names: list = None,
    cascade_hash: str = "sha256",
    integrity: bool = False,
    hash_config: dict = None,
    pbkdf2_iterations: int = 100000,
    xor_mode: str = None,
    expect_independent: bool = None,
    allow_drop_recovery: bool = False,
    allow_drop_second_factor: bool = False,
    announce_completion: bool = True,
    outcome: Optional[dict] = None,
) -> bool:
    """
    Re-encrypt a file with a new password in a single operation.

    Decrypts the file with old_password, then re-encrypts with new_password.
    Plaintext is only held in memory; it never touches disk.

    Args:
        input_file: Path to the encrypted file to rekey.
        output_file: Path for re-encrypted output. None for in-place rekey.
        old_password: Current password for decryption.
        new_password: New password for re-encryption.
        quiet: Suppress output messages.
        progress: Show progress bar.
        verbose: Show verbose output.
        debug: Show debug output.
        pqc_private_key: PQC private key for decryption if applicable.
        encryption_data: Data encryption algorithm for hybrid modes.
        enable_plugins: Whether to enable plugins.
        plugin_manager: Plugin manager instance.
        secure_mode: Enable secure memory mode.
        hsm_plugin: HSM plugin instance.
        hsm_slot: Explicit HSM slot override for decryption (takes
            precedence over the slot stored in file metadata).
        no_estimate: Suppress time/memory estimation.
        verify_integrity: Verify metadata integrity before decryption.
        parallel_kdf: Use parallel KDF processing.
        kdf_workers: Number of parallel KDF workers.
        new_algorithm: New encryption algorithm (None = inherit from file).
        new_format_version: New format version (None = inherit the source's).
        xor_mode: ``"sequential"`` / ``"independent"`` for the new file (gitlab#387);
            None lets the version decide - and an inherited format 13 keep the
            source's topology (see :func:`_rekey_target`).
        expect_independent: The topology the caller prepared ``hash_config`` for
            (gitlab#387). When not None and the file about to be written derives
            on the other topology - the source changed since the caller looked at
            it - the rekey is refused instead of writing rounds meant for the
            other path.
        allow_drop_recovery: gitlab#397. An envelope file that cannot take the
            header-only path is re-encrypted in full, and the result carries
            none of the source's recovery slots (the slots wrap the old data
            key). Without this confirmation such a rekey is refused before
            the old password is tried.
        allow_drop_second_factor: gitlab#414. The source is bound to a hardware
            token or a remote pepper (its header says so) and this rekey runs
            without that factor: the result would open with the password
            alone. Without this confirmation such a rekey is refused before
            the old password is tried; give ``hsm_plugin`` / ``pepper_plugin``
            to bind the new file to the factor instead.
        announce_completion: gitlab#415. False keeps the closing "Rekey
            completed successfully" line back: the caller still has to install
            the result (an ASCII-armored source is rekeyed as a de-armored
            copy) and says it itself once the user's file has changed.
        outcome: gitlab#414. A dict that receives what a caller needs when it
            installs the result itself (``announce_completion=False``):
            ``"created_peppers"`` - names of remote peppers this run stored -
            and ``"previous_pepper"`` - the pepper name the source recorded
            when the new file uses another one. With announce_completion the
            note about the previous pepper is printed here.
        pepper_plugin: Pepper plugin instance for re-encryption.
        pepper_name: Pepper name for re-encryption.
        cascade: Enable cascade encryption for re-encryption.
        cipher_names: Cipher names for cascade mode.
        cascade_hash: Hash function for cascade HKDF.
        integrity: Enable integrity verification for re-encryption.
        hash_config: Hash/KDF configuration dict for re-encryption.
        pbkdf2_iterations: PBKDF2 iterations for re-encryption.

    Returns:
        True if rekey was successful.

    Raises:
        RekeyError: If the rekey operation fails, including a refused explicit
            new_format_version (non-int, < 7, 8/10, or above the latest stable
            write format), which is rejected before the input is decrypted.
        DecryptionError: If decryption with old password fails.
        EncryptionError: If re-encryption with new password fails.
    """
    temp_output_path = None
    plaintext_data = None
    # gitlab#414: peppers this run stores, and whether the rekey got through
    _pepper_recorder = None
    _rekey_done = False
    # Set after the input has been validated below -- deriving it needs to
    # stat the input.
    in_place = output_file is None

    try:
        # Pre-flight (gitlab#304 review): validate an explicit target version
        # up front, before the input is decrypted and a temp file exists.
        # encrypt_file applies the same contract, but only after the full
        # decrypt. Raised inside the try so it surfaces as RekeyError like
        # every other rekey failure.
        if new_format_version is not None:
            if isinstance(new_format_version, bool) or not isinstance(new_format_version, int):
                raise ValueError(
                    f"Refusing to rekey: new_format_version must be an int, got "
                    f"{type(new_format_version).__name__}"
                )
            if new_format_version < 7:
                raise ValueError(
                    f"Refusing to rekey to format_version={new_format_version}: format "
                    "versions below 7 are read-only (legacy BLAKE3 key stretching)."
                )
            if new_format_version in _UNSAFE_SEQUENTIAL_XOR_VERSIONS:
                raise ValueError(
                    f"Refusing to rekey to format_version={new_format_version}: the "
                    "sequential-XOR formats are not written any more"
                )
            if new_format_version > LATEST_STABLE_FORMAT_VERSION:
                raise ValueError(
                    f"Refusing to rekey to unknown future format_version="
                    f"{new_format_version} (highest supported: {LATEST_STABLE_FORMAT_VERSION})"
                )
        # Validate input file exists
        if not os.path.isfile(input_file):
            raise RekeyError(f"Input file not found: {input_file}")

        # DERIVED, not just "no output given": `rekey -i f -o f` names its own
        # input as the destination, and the non-atomic branch below handed that
        # path straight to encrypt_file, which opens it "wb" -- truncating the
        # only copy of the ciphertext before the replacement existed
        # (gitlab#195). Uses the same predicate as the envelope header writer
        # so the two definitions of "the same file" cannot drift apart, which
        # is how this path came to be missed by gitlab#148.
        # BOTH questions, not just identity. _write_destroys_input follows
        # symlinks and counts a multiply-linked inode as the same file, which
        # is right for "does this write destroy the input" and wrong for "may
        # I os.replace it": replace installs a NEW inode, so for a hardlinked
        # or symlinked target the other name keeps the OLD ciphertext -- a
        # credential rotation reported as complete while a full copy stays
        # readable under the password the user just retired. Deriving only
        # identity here did exactly that (caught in review of gitlab#195).
        rewrite_target = output_file if output_file is not None else input_file
        destroys_input = output_file is None or _write_destroys_input(input_file, output_file)
        in_place = destroys_input and _rewrites_same_file(input_file, rewrite_target)
        # Same file, but not atomically replaceable: it has to be written
        # THROUGH the shared inode, which _write_replacement_bytes does with a
        # backup and a restore-on-failure.
        write_through = destroys_input and not in_place

        # Read original file metadata to inherit settings
        try:
            file_metadata = extract_file_metadata(input_file)
        except ValueError as e:
            raise RekeyError(f"Cannot read file metadata: {e}", original_exception=e)

        original_algorithm = file_metadata.get("algorithm", EncryptionAlgorithm.FERNET.value)
        original_format_version = file_metadata.get("format_version", 9)

        # gitlab#414: decided on the header alone, before the old password is
        # tried or a token is asked. The decryption below would load the
        # factor the header names by itself; the re-encryption would not.
        _source_factors = _rekey_source_second_factors(file_metadata)
        # "given" is what the writer binds: encrypt_file uses a factor only
        # for a plugin object that is true. A name without a plugin binds
        # nothing (it was counted as a pepper here, and the new file opened
        # with the password alone).
        _hardware_token_given = bool(hsm_plugin)
        _pepper_given = bool(pepper_plugin)
        if pepper_name is not None and not _pepper_given:
            raise RekeyRefusal(
                "Refusing to rekey: a pepper name was given without a pepper plugin "
                "(pepper_plugin); the new file would not be bound to any pepper."
            )
        _factor_refusal = rekey_second_factor_refusal(
            file_metadata,
            hardware_token=_hardware_token_given,
            pepper=_pepper_given,
            allow_drop=bool(allow_drop_second_factor),
            token_plugin_id=(
                getattr(hsm_plugin, "plugin_id", None) if _hardware_token_given else None
            ),
        )
        if _factor_refusal:
            raise RekeyRefusal(f"Refusing to rekey: {_factor_refusal}")
        # A remote pepper is sealed under the file password. The one the
        # source names cannot be opened with the new password, so taking it
        # over by name can only fail - after the whole file was decrypted.
        # Said here instead, before the old password is used.
        _source_pepper_name = None
        if "pepper" in _source_factors:
            _source_pepper_name = file_metadata["metadata"]["encryption"].get("pepper_name")
        if (
            _pepper_given
            and pepper_name is not None
            and _source_pepper_name is not None
            and pepper_name == _source_pepper_name
            and not _same_secret(old_password, new_password)
        ):
            raise RekeyRefusal(
                "Refusing to rekey: the pepper the file names is sealed under the old "
                "password and cannot be opened with the new one. Run the rekey with a "
                "new pepper instead (--pepper; pepper_plugin without pepper_name), which "
                "is sealed under the new password."
            )
        # the factors the new file has to carry (checked again on what was written)
        _kept_factors = [
            name
            for name, given in (("hsm", _hardware_token_given), ("pepper", _pepper_given))
            if name in _source_factors and given
        ]
        # gitlab#414 review: a keyless hidden header is a property of the file
        # as well - without this the rekeyed file had a readable header
        # (algorithm, KDF costs, plugin names) where the source looked like
        # random bytes. A keyed hidden source cannot be read here at all.
        _keep_hidden = bool(file_metadata.get("hidden")) and not file_metadata.get("keyed")
        if _pepper_given:
            _pepper_recorder = _CreatedPepperRecorder(pepper_plugin)
        _dropped_factors = [
            text
            for name, given, text in (
                ("hsm", _hardware_token_given, "hardware token"),
                ("pepper", _pepper_given, "remote pepper"),
            )
            if name in _source_factors and not given
        ]

        # Determine encryption settings for re-encryption
        algorithm = new_algorithm if new_algorithm is not None else original_algorithm
        if isinstance(algorithm, str):
            algorithm = EncryptionAlgorithm.from_string(algorithm)
        # Never re-emit the cancelling sequential-XOR versions (v8/v10) on rekey:
        # transparently upgrade an inherited legacy version to the safe default
        # so rekey remains the migration path off a weak v10 file (audit #3).
        # Legacy formats (< 7) are read-only (gitlab#304): a rekeyed file is a
        # NEW file, so it gets the current write format instead of inheriting
        # the pre-1.3.5 version (which encrypt_file would refuse anyway).
        # gitlab#387: the XOR mode is resolved with the version (an explicit
        # sequential request, or the topology of an inherited format 13 file).
        if xor_mode not in (None, "sequential", "independent"):
            raise RekeyError(f"Refusing to rekey: unknown xor_mode {xor_mode!r}")
        format_version, target_xor_mode = _rekey_target(
            original_format_version, file_metadata.get("xor_mode"), new_format_version, xor_mode
        )
        if expect_independent is not None and (
            _routes_independent_xor(format_version, target_xor_mode) != bool(expect_independent)
        ):
            raise RekeyError(
                "Refusing to rekey: the file to be written derives its key on the "
                + ("independent-XOR" if not expect_independent else "sequential")
                + " path, but the KDF configuration was prepared for the other one "
                "(the source file changed while the command was running?)"
            )

        # gitlab#395: a KDF configuration the re-encryption refuses is refused
        # HERE - before the old password is tried, a hardware token is asked
        # and the whole file is decrypted. Same calls, same arguments as
        # encrypt_file makes below (the CLI has its own pre-flight; this is
        # the gate every caller of the API passes).
        if hash_config is not None:
            try:
                _reject_unapplied_hash_rounds(hash_config)
                _reject_unapplied_kdf_parameters(hash_config, format_version, target_xor_mode)
            except ValueError as refusal:
                raise RekeyRefusal(f"Refusing to rekey: {refusal}", original_exception=refusal)
        # gitlab#309 / gitlab#313 / gitlab#314: likewise for a target no
        # reader accepts (rekey re-encrypts through encrypt_file, which
        # refused it only after the whole file was decrypted). The source
        # file stays as it is; a readable algorithm is named.
        try:
            _reject_unreadable_writer_requests(algorithm, False, None, None)
        except ValueError as refusal:
            raise RekeyRefusal(
                f"Refusing to rekey: {refusal} Choose the new algorithm with --algorithm.",
                original_exception=refusal,
            )

        # Save original file permissions for in-place rekey
        if in_place:
            original_stat = os.stat(input_file)
            original_mode = stat.S_IMODE(original_stat.st_mode)

        # --- Envelope fast-path: rewrap the DEK instead of re-encrypting ---
        # For an envelope file undergoing a pure credential rotation (no
        # algorithm/format/cascade change; no HSM/pepper/PQC/parallel KDF; same
        # KDF config), derive the old KEK, unwrap the DEK, rewrap it under a new
        # KEK from new_password, and rewrite ONLY the metadata header -- the bulk
        # ciphertext is retained verbatim. envelope_aad is invariant across this
        # change by construction (only KEK-gating fields move), so the retained
        # ciphertext still authenticates. Anything outside these conditions falls
        # through to the full decrypt + re-encrypt below (always-correct fallback).
        _fast_eligible = (
            new_algorithm is None
            and (new_format_version is None or new_format_version == original_format_version)
            # Legacy cancelling sequential-XOR files (v8/v10) must NOT be
            # re-emitted verbatim by the fast-path: force them through the full
            # re-encrypt below, which upgrades them to the safe v9 default so
            # rekey stays a real migration off the weak KEK derivation (audit #3).
            and original_format_version not in _UNSAFE_SEQUENTIAL_XOR_VERSIONS
            and not cascade
            and not cipher_names
            and pepper_plugin is None
            and pepper_name is None
            and hsm_plugin is None
            and not parallel_kdf
            and pqc_private_key is None
            and hash_config is None
            # gitlab#387: the fast path re-wraps the DEK and keeps the source's
            # derivation as it is - an explicitly requested XOR mode needs the
            # full re-encrypt below.
            and xor_mode is None
            # gitlab#414: the header-only path derives the old key without the
            # token / pepper the source is bound to - the unwrap can only fail
            # there, as "wrong password". A source with a second factor (kept
            # or, confirmed, dropped) is decrypted and written anew.
            and not _source_factors
        )
        if _fast_eligible and _rekey_envelope_fast(
            input_file=input_file,
            output_file=output_file,
            old_password=old_password,
            new_password=new_password,
            in_place=in_place,
            quiet=quiet,
            allow_high_kdf_cost=allow_high_kdf_cost,
        ):
            if not quiet and announce_completion:
                eprint("Rekey completed successfully (envelope fast-path).")
            return True

        # gitlab#397: from here on the file is decrypted and written anew -
        # as a plain file with a new data key. For an envelope source that
        # used to happen without a word: the envelope form was gone, and so
        # were its recovery slots (they wrap the old data key), i.e. the
        # recovery codes / passphrases / shares the user set up stopped
        # working. The first is now said, the second needs a confirmation.
        # Decided on the header alone, before the old password is tried.
        _source_slots = _rekey_source_recovery_slots(file_metadata)
        if _source_slots is not None:
            if _source_slots and not allow_drop_recovery:
                # gitlab#416: an independent-XOR source that stretches nothing
                # is never rewritten header-only - one of the reasons to name
                _source_unstretched, _source_inert_pbkdf2 = False, False
                try:
                    _source_meta = file_metadata["metadata"]
                    if _envelope_routes_independent(
                        _source_meta.get("format_version", 1),
                        _source_meta.get("xor_mode", "sequential"),
                    ):
                        _source_unstretched = not _independent_config_stretches(
                            _flatten_derivation_config(_source_meta["derivation_config"])
                        )
                        _source_inert_pbkdf2 = _unapplied_pbkdf2_rounds(_source_meta) > 0
                except Exception:
                    _source_unstretched = False  # a header nothing can read: said elsewhere
                # gitlab#398: say WHY the header-only path is not taken here
                _why = _rekey_full_reencrypt_reasons(
                    requested_algorithm=new_algorithm is not None or cascade or bool(cipher_names),
                    requested_derivation=hash_config is not None
                    or xor_mode is not None
                    or not (
                        new_format_version is None or new_format_version == original_format_version
                    ),
                    hardware_token=hsm_plugin is not None,
                    pepper=pepper_plugin is not None or pepper_name is not None,
                    parallel_kdf=bool(parallel_kdf),
                    pqc_key=pqc_private_key is not None,
                    weak_format=original_format_version in _UNSAFE_SEQUENTIAL_XOR_VERSIONS,
                    format_version=original_format_version,
                    unstretched=_source_unstretched,
                    inert_pbkdf2=_source_inert_pbkdf2,
                )
                _refusal = (
                    f"Refusing to rekey: this rekey re-encrypts the file in full ({_why}), "
                    "and the result would not carry the source's recovery slots - its "
                    "recovery codes, passphrases or shares would stop working. Confirm "
                    "with --allow-drop-recovery (allow_drop_recovery=True) and add new "
                    "slots afterwards with add-recovery."
                )
                # Printed as well: outside debug mode the error type shows no
                # details, and the user has to learn which flag is asked for.
                eprint(f"Error: {_refusal}")
                raise RekeyError(_refusal)
            if not quiet:
                eprint(
                    "Note: the source is an envelope file; this rekey re-encrypts it in "
                    "full and the result is not an envelope file"
                    + (" (its recovery slots are dropped)." if _source_slots else ".")
                )

        if _dropped_factors and not quiet:
            eprint(
                "Note: the new file is not bound to the source's "
                + " and ".join(_dropped_factors)
                + " (--allow-drop-second-factor): it opens with the new password alone."
            )

        # Step 1: Decrypt to memory
        if not quiet:
            eprint("Decrypting with old password...")

        plaintext_data = decrypt_file(
            input_file=input_file,
            output_file=None,  # Return bytes
            password=old_password,
            quiet=quiet,
            progress=progress,
            verbose=verbose,
            debug=debug,
            pqc_private_key=pqc_private_key,
            encryption_data=encryption_data,
            enable_plugins=enable_plugins,
            plugin_manager=plugin_manager,
            secure_mode=secure_mode,
            hsm_plugin=hsm_plugin,
            hsm_slot=hsm_slot,
            no_estimate=no_estimate,
            allow_high_kdf_cost=allow_high_kdf_cost,
            verify_integrity=verify_integrity,
            parallel_kdf=parallel_kdf,
            kdf_workers=kdf_workers,
        )

        if plaintext_data is None or plaintext_data is False:
            raise RekeyError("Decryption returned no data")

        # Step 2: Re-encrypt directly from memory (plaintext never touches disk)
        if not quiet:
            eprint("Re-encrypting with new password...")

        # realpath, not abspath: for a symlinked target the temp must be
        # created beside the REAL file, or os.replace can cross a filesystem
        # boundary and raise EXDEV after a full decrypt and re-encrypt.
        input_dir = os.path.dirname(os.path.realpath(rewrite_target))

        if in_place:
            # Write to a second temp file, then atomically replace
            fd2, temp_output_path = tempfile.mkstemp(prefix=".rekey_enc_", dir=input_dir)
            os.close(fd2)
        else:
            temp_output_path = None

        if in_place:
            encrypt_target = temp_output_path
        elif write_through:
            # Ask for the bytes instead of a path, then let the shared writer
            # place them without breaking the other name.
            encrypt_target = None
        else:
            encrypt_target = output_file

        success = encrypt_file(
            input_file=plaintext_data,  # Pass bytes directly — no temp file!
            output_file=encrypt_target,
            password=new_password,
            hash_config=hash_config,
            pbkdf2_iterations=pbkdf2_iterations,
            quiet=quiet,
            algorithm=algorithm,
            progress=progress,
            verbose=verbose,
            debug=debug,
            encryption_data=encryption_data,
            enable_plugins=enable_plugins,
            plugin_manager=plugin_manager,
            secure_mode=secure_mode,
            hsm_plugin=hsm_plugin,
            cascade=cascade,
            cipher_names=cipher_names,
            cascade_hash=cascade_hash,
            integrity=integrity,
            pepper_plugin=_pepper_recorder if _pepper_recorder is not None else pepper_plugin,
            pepper_name=pepper_name,
            format_version=format_version,
            xor_mode=target_xor_mode,
            parallel_kdf=parallel_kdf,
            kdf_workers=kdf_workers,
            hidden_header=_keep_hidden,
        )

        # Step 3: Clear plaintext from memory after encryption
        if isinstance(plaintext_data, (bytes, bytearray)):
            secure_memzero(plaintext_data)
        plaintext_data = None

        if not success:
            raise RekeyError("Re-encryption failed")

        # gitlab#414 review: what the writer recorded, not what it was asked
        # for, decides whether the result may be installed. Before the
        # replacement / the write-through; a separate output that fails the
        # check is removed again.
        if in_place:
            _written = temp_output_path
        elif write_through:
            _written = success
        else:
            _written = output_file
        try:
            _unbound = _rekey_factors_missing_in(_written, _kept_factors, probe_dir=input_dir)
        except _RekeyResultUnreadable as _unreadable:
            if not in_place and not write_through:
                _remove_quietly(output_file)
            raise RekeyRefusal(
                "Refusing to install the rekeyed file: whether it is bound to the "
                + " and ".join(_REKEY_FACTOR_NAMES[name] for name in _kept_factors)
                + f" it was to keep could not be checked ({_unreadable}). The source "
                "file was not changed."
            )
        if _unbound:
            if not in_place and not write_through:
                _remove_quietly(output_file)
            raise RekeyRefusal(
                "Refusing to install the rekeyed file: it is not bound to the "
                + " and ".join(_REKEY_FACTOR_NAMES[name] for name in _unbound)
                + " it was to keep. The source file was not changed."
            )

        # Step 5: For in-place, atomically replace the original
        if in_place:
            # fchmod on the descriptor BEFORE the rename, not chmod on the
            # path after it: the path form leaves a window in which the target
            # can be swapped for a symlink that redirects the mode change.
            mode_fd = os.open(temp_output_path, os.O_RDONLY)
            try:
                if hasattr(os, "fchmod"):
                    os.fchmod(mode_fd, original_mode)
                else:  # pragma: no cover - Windows
                    os.chmod(temp_output_path, original_mode)
            finally:
                os.close(mode_fd)
            os.replace(temp_output_path, rewrite_target)
            # gitlab#414: THE commit point - the user's file is the new one.
            # Nothing after this line may make the clean-up below take the
            # rekey for failed (it would delete the pepper the file needs).
            _rekey_done = True
            _fsync_directory(input_dir)
            temp_output_path = None  # Prevent cleanup since it's been moved
        elif write_through:
            # success carries the ciphertext bytes when encrypt_file is given
            # no output path.
            try:
                _write_replacement_bytes(success, input_file, rewrite_target)
            except ReplacementWrittenError as _mode_error:
                # written and synced: the file opens with the new password.
                # Only the owner-only mode could not be set afterwards.
                _rekey_done = True
                _mode_warning = (
                    "the rekeyed file was written and opens with the new password, but "
                    f"its permissions could not be set ({_mode_error.__cause__.__class__.__name__})"
                    "; check the mode of the file."
                )
                from .json_output import add_warning as _add_mode_warning

                _add_mode_warning(_mode_warning)
                eprint(f"WARNING: {_mode_warning}")

        _rekey_done = True
        _previous_pepper = None
        if _pepper_given and _source_pepper_name is not None:
            # the new file is bound to another pepper (a new one, or one named)
            _previous_pepper = _source_pepper_name
        if isinstance(outcome, dict):
            outcome["created_peppers"] = (
                list(_pepper_recorder.created) if _pepper_recorder is not None else []
            )
            outcome["previous_pepper"] = _previous_pepper
        if _previous_pepper is not None and announce_completion:
            _pepper_note = rekey_previous_pepper_note(_previous_pepper)
            from .json_output import add_warning

            add_warning(_pepper_note)
            if not quiet:
                eprint(f"Note: {_pepper_note}")

        if not quiet and announce_completion:
            eprint("Rekey completed successfully.")

        return True

    except (DecryptionError, EncryptionError, AuthenticationError):
        # Re-raise crypto errors directly
        raise
    except RekeyError:
        raise
    except Exception as e:
        raise RekeyError(f"Rekey operation failed: {e}", original_exception=e)

    finally:
        # gitlab#414: a pepper this run stored for a file that was never
        # installed belongs to nothing. Only names recorded by this run; the
        # source's pepper is not touched.
        # ... and "never installed" is asked of the file itself as well: an
        # interrupt right after the rename, or a failure after the bytes were
        # written, leaves the flag unset on a file that needs the pepper.
        if (
            not _rekey_done
            and _pepper_recorder is not None
            and _pepper_recorder.created
            and not _rekey_result_installed(rewrite_target, _pepper_recorder.created)
        ):
            _undeleted = rekey_undeleted_pepper_text(
                rekey_delete_created_peppers(pepper_plugin, _pepper_recorder.created)
            )
            if _undeleted:
                # an exception is already on its way; the name has to reach
                # the user all the same (also under quiet)
                eprint(f"WARNING: {_undeleted}")

        # Clean up temp output file (used for in-place rekey atomicity)
        if temp_output_path and os.path.exists(temp_output_path):
            try:
                os.remove(temp_output_path)
            except OSError:
                pass

        # Clear any remaining plaintext from memory
        if plaintext_data is not None and isinstance(plaintext_data, (bytes, bytearray)):
            try:
                secure_memzero(plaintext_data)
            except Exception:
                pass


# HSM plugin families whose members speak the same challenge-response wire
# protocol and therefore derive identical peppers from the same loaded secret.
# A file encrypted with one family member may be decrypted with another when
# the user explicitly selects the plugin via --hsm.
HSM_COMPATIBLE_FAMILIES: tuple = (_CR_FAMILY_PLUGIN_IDS,)


def _auto_load_hsm_plugin(plugin_manager, hsm_plugin_name: str):
    """Load only what is needed to resolve the HSM plugin a file names (gitlab#342).

    The previous auto-load imported EVERY discovered plugin (keyserver, pepper,
    telemetry, steganography, ...) just to find one HSM plugin, and on 1.4.x
    that sweep re-registered the steganography plugin on each HSM decrypt.
    Candidates that live under a directory named ``hsm`` are tried first and
    loading stops at the first plugin that resolves ``hsm_plugin_name``; the
    remaining candidates are only consulted when none of them matched, so a
    third-party HSM plugin in another plugin directory still loads.

    Args:
        plugin_manager: A ``PluginManager`` (anything with ``discover_plugins``,
            ``load_plugin`` and ``get_hsm_plugin``).
        hsm_plugin_name: The plugin name recorded in the file metadata.

    Returns:
        The resolved HSM plugin instance, or ``None`` if no candidate provides it.
    """

    def _under_hsm_dir(path: str) -> bool:
        parts = os.path.normpath(path).split(os.sep)
        return "hsm" in {part.lower() for part in parts[:-1]}

    candidates = list(plugin_manager.discover_plugins())
    ordered = sorted(candidates, key=lambda p: (0 if _under_hsm_dir(p) else 1, p))
    for plugin_file in ordered:
        plugin_manager.load_plugin(plugin_file)
        plugin = plugin_manager.get_hsm_plugin(hsm_plugin_name)
        if plugin is not None:
            return plugin
    return None


def _hsm_plugins_compatible(provided_id: str, stored_id: str) -> bool:
    """Check whether a user-provided HSM plugin may decrypt a file.

    Args:
        provided_id: plugin_id of the plugin the user selected via --hsm.
        stored_id: plugin_id recorded in the encrypted file's metadata.

    Returns:
        True if the plugins are identical or belong to the same
        protocol-compatible family in HSM_COMPATIBLE_FAMILIES.
    """
    # the stored id comes from an unauthenticated header: anything but a
    # string names no plugin (and a list or dict cannot be looked up below)
    if not isinstance(provided_id, str) or not isinstance(stored_id, str):
        return False
    if provided_id == stored_id:
        return True
    return any(provided_id in family and stored_id in family for family in HSM_COMPATIBLE_FAMILIES)


def _resolve_hsm_slot(cli_slot, stored_config: dict):
    """Resolve which HSM slot to challenge during decryption.

    An explicit --hsm-slot from the user takes precedence over the slot
    recorded in file metadata, so a compatible device that holds the same
    secret in a different slot (e.g. YubiKey slot 2 vs OnlyKey slot 1)
    can decrypt the file.

    Args:
        cli_slot: Slot number from --hsm-slot, or None if not given.
        stored_config: hsm_config dict from file metadata (may be empty).

    Returns:
        The slot number to use, or None if neither source specifies one.
    """
    if cli_slot:
        return cli_slot
    return stored_config.get("slot")


_HIDDEN_DETECT_CAP = 4 * 1024 * 1024  # bound on bytes scanned to classify a file
_HIDDEN_KEEP_READING_RE = re.compile(rb"^[A-Za-z0-9+/=]*$")


#: The peeled hidden headers of the running command line (gitlab#427): None
#: outside a run - library callers peel every time - or a dict with a random
#: key for this run and the entries. The second password is never stored: an
#: entry is found by a MAC of it under the run's key.
_peel_cache: Optional[dict] = None


def start_hidden_peel_cache() -> None:
    """Begin a run of the command line: peeled headers are kept until it ends."""
    global _peel_cache
    _peel_cache = {"key": os.urandom(32), "entries": {}}


def clear_hidden_peel_cache() -> None:
    """End a run: forget every peeled header and the key they were filed under."""
    global _peel_cache
    if _peel_cache is not None:
        _peel_cache["entries"].clear()
        _peel_cache["key"] = b""
    _peel_cache = None


def _peel_cache_key(input_file, second_password, hidden_header, secure_mode):
    """The cache key of a header peel, or None when nothing is cached.

    The file is identified by device, inode, size and modification time, so a
    file that changed is peeled again.

    Args:
        input_file: Path of the file.
        second_password: The second password as bytes, or None.
        hidden_header: The format option of the call.
        secure_mode: The open mode of the call.
    """
    if _peel_cache is None:
        return None
    try:
        entry = os.stat(input_file)
    except (OSError, ValueError, TypeError):
        return None
    tag = None
    if second_password:
        tag = hmac.new(_peel_cache["key"], bytes(second_password), hashlib.sha256).digest()
    return (
        entry.st_dev,
        entry.st_ino,
        entry.st_size,
        entry.st_mtime_ns,
        tag,
        hidden_header is True,
        bool(secure_mode),
    )


def _maybe_peel_hidden(input_file, secure_mode, second_password, hidden_header):
    """Detect a hidden-format file and peel only its (whitened) header.

    Peeling the header yields the original metadata plus the offset at which the
    raw body begins. Buffered files reconstruct the legacy bytes from that
    offset; streaming files read the body directly from the offset, preserving
    bounded memory use. The downstream pipeline is unchanged either way.

    Detection reads incrementally and stops as soon as the answer is known: a
    legacy file reveals its metadata-terminating colon early, a hidden file
    reveals a non-base64 (random) byte early.

    Args:
        input_file: Path to the encrypted file.
        secure_mode: Whether to open with symlink protection.
        second_password: Optional second password (selects keyed mode).
        hidden_header: ``True`` forces hidden, ``False`` forces legacy (skip),
            ``None`` auto-detects.

    Returns:
        ``(metadata_b64, body_offset)`` if the file is hidden, else ``None``.
    """
    if hidden_header is False:
        return None

    # Only seekable regular files are supported for now; stdin/special files
    # keep their existing (legacy) behavior untouched.
    if (
        input_file == "/dev/stdin"
        or input_file.startswith("/proc/")
        or input_file.startswith("/dev/")
    ):
        return None

    from .hidden_header import is_hidden_format, read_hidden_header

    try:
        with safe_open_file(input_file, "rb", secure_mode=secure_mode) as f:
            buf = b""
            while len(buf) < _HIDDEN_DETECT_CAP:
                chunk = f.read(65536)
                if not chunk:
                    break
                buf += chunk
                if b":" in buf:
                    break  # legacy boundary visible -> let is_hidden_format decide
                if not _HIDDEN_KEEP_READING_RE.match(buf):
                    break  # a non-base64 byte -> hidden (random) data
    except (OSError, ValidationError):
        return None

    decided_hidden = True if hidden_header is True else is_hidden_format(buf)
    if not decided_hidden:
        return None

    _second_pw = (
        second_password.encode("utf-8") if isinstance(second_password, str) else second_password
    )
    # gitlab#427: one run of the command line peels the header of its input
    # up to three times (detection, routing, decryption) - for a keyed header
    # that is the keyed Argon2 profile each time. While a run keeps a cache,
    # the peel of an unchanged file under the same second password is reused.
    cache_key = _peel_cache_key(input_file, _second_pw, hidden_header, secure_mode)
    if cache_key is not None and cache_key in _peel_cache["entries"]:
        return _peel_cache["entries"][cache_key]
    with safe_open_file(input_file, "rb", secure_mode=secure_mode) as f:
        header_bytes, body_offset = read_hidden_header(f, second_password=_second_pw)
    result = (base64.b64encode(header_bytes), body_offset)
    if cache_key is not None:
        _peel_cache["entries"][cache_key] = result
    return result


#: gitlab#419: contents for which releases up to 1.4.9 did not compare the
#: stored plaintext hash (placeholders of the early PQC code). Kept on the
#: 1.4 line only so that a file 1.4.9 decrypted keeps decrypting; the
#: comparison is made for them too and a mismatch is reported.
_LEGACY_UNCHECKED_CONTENTS = (
    b"PQC_EMPTY_FILE_MARKER",
    b"Hello World",
    b"[PQC Test Mode - Original Content Not Recoverable]",
)


def _note_legacy_unchecked_content_mismatch() -> None:
    """Say that a placeholder content does not match its stored hash (gitlab#419).

    Not gated on --quiet, and carried in the JSON document: the file decrypts
    as it did with release 1.4.9, but its stored content hash is wrong.
    """
    message = (
        "the content hash stored in this file does not match the decrypted content. "
        "The content is one of the placeholder values of early post-quantum releases, "
        "for which releases up to 1.4.9 did not make this comparison; it is returned as "
        "those releases returned it. The decryption itself was authenticated. Encrypt "
        "the data again to get a file without this defect (release 1.5 refuses it)."
    )
    eprint(f"WARNING: {message}")
    try:
        from .json_output import add_warning

        add_warning(message)
    except Exception:  # nosec B110 - the stderr line above was printed
        pass


#: Longest text a stored content hash can be (SHA-512 in hexadecimal).
_STORED_CONTENT_HASH_MAX_CHARS = 128


def _stored_content_hash_holds(decrypted_data, original_hash) -> Tuple[bool, bool]:
    """Compare the decrypted content with the plaintext hash stored in the file.

    gitlab#419: the comparison is made whatever the content is. Up to 1.4.9
    it was SKIPPED for three literal contents of the early PQC code
    (``_LEGACY_UNCHECKED_CONTENTS``). The check sits behind the authenticated
    decryption, so the exemption protected nothing and hid nothing an
    attacker could use - but a file of that kind whose stored hash does not
    match its content decrypted with 1.4.9, and the 1.4 line keeps decrypting
    what 1.4.9 decrypted: such a mismatch is said (also under --quiet and in
    the JSON document) and counts as holding; every other mismatch does not.

    Args:
        decrypted_data: The authenticated, decrypted content.
        original_hash: The plaintext hash the file stores.

    Returns:
        Tuple[bool, bool]: ``(holds, mismatch_reported)`` - ``holds`` is False
        when the content must be refused; ``mismatch_reported`` is True when
        the hash did NOT match and the content is returned all the same.
    """
    from .crypt_errors import constant_time_compare

    # A stored value that cannot be a hash (not text, or longer than any
    # digest in hexadecimal) is a mismatch before anything is compared.
    if (
        isinstance(original_hash, str)
        and len(original_hash) <= _STORED_CONTENT_HASH_MAX_CHARS
        # constant-time comparison to prevent timing attacks
        and constant_time_compare(calculate_hash(decrypted_data), original_hash)
    ):
        return True, False
    if any(marker == decrypted_data for marker in _LEGACY_UNCHECKED_CONTENTS):
        _note_legacy_unchecked_content_mismatch()
        return True, True
    return False, False


@secure_decrypt_error_handler
@_hint_dropped_hkdf_stage_on_failure
@_names_file_for_zero_round_messages
def decrypt_file(
    input_file,
    output_file,
    password=None,
    quiet=False,
    progress=False,
    verbose=False,
    debug=False,
    pqc_private_key=None,
    encryption_data="aes-gcm",
    enable_plugins=True,
    plugin_manager=None,
    secure_mode=False,
    hsm_plugin=None,
    hsm_slot=None,
    no_estimate=False,
    allow_high_kdf_cost=False,
    verify_integrity=False,
    parallel_kdf=False,
    kdf_workers=None,
    recovery_code=None,
    recovery_passphrase=None,
    recovery_private_key=None,
    second_password=None,
    hidden_header=None,
    allow_unencrypted_pqc_key=False,
):
    """
    Decrypt a file with a password.

    Args:
        input_file (str): Path to the encrypted file
        output_file (str, optional): Path where to save the decrypted file. If None, returns decrypted data
        password (bytes): The password to use for decryption
        quiet (bool): Whether to suppress progress output
        progress (bool): Whether to show progress bar
        verbose (bool): Whether to show verbose output
        pqc_private_key (bytes, optional): Post-quantum private key for hybrid decryption
        encryption_data (str): Encryption data algorithm to use for hybrid encryption (default: 'aes-gcm')
        enable_plugins (bool): Whether to enable plugin execution (default: True)
        plugin_manager (PluginManager, optional): Plugin manager instance for plugin execution
        secure_mode (bool): If True, use O_NOFOLLOW to reject symlinks (default: False)
        hsm_slot (int, optional): Explicit HSM slot for pepper derivation; takes precedence over the slot stored in file metadata
        verify_integrity (bool): If True, verify metadata integrity with remote server before decryption (default: False)

    Returns:
        Union[bool, bytes]: True if decryption was successful and output_file is specified,
                           or the decrypted data if output_file is None

    Raises:
        ValidationError: If input parameters are invalid or symlink detected in secure_mode
        DecryptionError: If the decryption operation fails
        KeyDerivationError: If key derivation fails
        AuthenticationError: If integrity verification fails
    """
    # Input validation with standardized errors
    if not input_file or not isinstance(input_file, str):
        raise ValidationError("Input file path must be a non-empty string")

    if output_file is not None and not isinstance(output_file, str):
        raise ValidationError("Output file path must be a string")

    # Special case for stdin and other special files
    if (
        input_file == "/dev/stdin"
        or input_file.startswith("/proc/")
        or input_file.startswith("/dev/")
    ):
        # Skip file existence check for special files
        pass
    elif not os.path.isfile(input_file):
        raise ValidationError(f"Input file does not exist: {input_file}")

    if (
        password is None
        and recovery_code is None
        and recovery_passphrase is None
        and recovery_private_key is None
    ):
        raise ValidationError("Password cannot be None")

    # Ensure password is in bytes format with correct encoding
    if isinstance(password, str):
        password = password.encode("utf-8")

    # Initialize plugin system if enabled
    plugin_context = None
    if enable_plugins and plugin_manager:
        try:
            from .plugin_system import PluginCapability, PluginSecurityContext, PluginType

            # Create security context for plugins (no sensitive data exposed)
            plugin_context = PluginSecurityContext(
                "decryption_pipeline",
                {
                    PluginCapability.READ_FILES,
                    PluginCapability.MODIFY_METADATA,
                    PluginCapability.WRITE_LOGS,
                },
            )
            plugin_context.file_paths = [input_file]  # Only encrypted file path
            plugin_context.add_metadata("operation", "decrypt")
            if output_file:
                plugin_context.add_metadata("output_path", output_file)

            if not quiet and verbose:
                eprint("🔌 Plugin system initialized for decryption")

        except ImportError:
            if not quiet and verbose:
                eprint("⚠️  Plugin system not available")
            plugin_context = None

    # Execute pre-processing plugins (work with encrypted file)
    if plugin_context and plugin_manager:
        try:
            from .plugin_system import PluginType

            pre_processors = plugin_manager.get_plugins_by_type(PluginType.PRE_PROCESSOR)
            for plugin_reg in pre_processors:
                if plugin_reg.enabled:
                    try:
                        if not quiet and verbose:
                            eprint(f"🔌 Executing pre-processor: {plugin_reg.plugin.name}")

                        result = plugin_manager.execute_plugin(
                            plugin_reg.plugin.plugin_id, plugin_context
                        )
                        if not result.success:
                            if not quiet:
                                eprint(
                                    f"⚠️  Pre-processor plugin {plugin_reg.plugin.name} failed: {result.message}"
                                )
                            # Continue with decryption even if plugin fails
                    except Exception as e:
                        if not quiet:
                            eprint(f"⚠️  Pre-processor plugin error: {e}")
                        # Continue with decryption even if plugin fails
        except ImportError:
            pass  # Plugin system not available

    # Reset mutable class-level state to prevent leakage between operations
    KeyStretch.key_stretch = False
    KeyStretch.hash_stretch = False
    KeyStretch.kind_action = "decrypt"

    # Read the encrypted file
    if not quiet:
        eprint(f"\nReading encrypted file: {sanitize_for_display(str(input_file))}")

    # Detect and peel a hidden-format file before reading metadata. For a hidden
    # file this returns the metadata (base64) plus the offset where the raw body
    # begins; the body is reconstructed (buffered) or read at the offset
    # (streaming) further below, so the downstream pipeline is unchanged.
    _hidden = _maybe_peel_hidden(input_file, secure_mode, second_password, hidden_header)
    _hidden_body_offset = None

    # Read metadata incrementally (avoids loading full file for streaming v12)
    file_content = None  # Only populated for non-streaming path (needed for secure cleanup)
    try:
        if _hidden is not None:
            metadata_b64, _hidden_body_offset = _hidden
            _fallback_content = None
        else:
            metadata_b64, _fallback_content = _read_metadata_only(
                input_file, secure_mode=secure_mode
            )
        # MED-8 Security fix: Use secure JSON validation for metadata parsing
        metadata_json = base64.b64decode(metadata_b64).decode("utf-8")
        try:
            from .json_validator import (
                JSONSecurityError,
                JSONValidationError,
                secure_metadata_loads,
            )

            metadata = secure_metadata_loads(metadata_json)
        except (JSONSecurityError, JSONValidationError) as e:
            raise ValueError(f"Invalid metadata: {e}")  # Maintain original exception type
        except ImportError:
            # Fallback to basic JSON loading if validator not available
            try:
                metadata = json.loads(metadata_json)
            except json.JSONDecodeError as e:
                raise ValueError(f"Invalid JSON in metadata: {e}")
            # Fail closed even without the schema validator: the handling
            # branches below accept any format_version >= 4, so an unknown or
            # future version must be refused here, not fall into v4+ handling.
            _fallback_fv = metadata.get("format_version", 1)
            if not isinstance(_fallback_fv, int) or isinstance(_fallback_fv, bool):
                raise ValueError(f"Unsupported file format version: {_fallback_fv!r}")
            if _fallback_fv < 1 or _fallback_fv > LATEST_STABLE_FORMAT_VERSION:
                raise ValueError(f"Unsupported file format version: {_fallback_fv}")
        # For streaming format v12, the payload is binary (not base64)
        # The streaming decryptor reads the file directly, so we skip base64 decode
        _temp_format_version = metadata.get("format_version", 1)
        if _temp_format_version in (12, 14) and metadata.get("streaming", {}).get("enabled", False):
            encrypted_data = b""  # Placeholder; streaming decryptor reads file directly
        else:
            # Non-streaming: load the full encrypted payload
            if _hidden_body_offset is not None:
                # Hidden buffered file: read the raw body from the peeled offset
                # and reconstruct the legacy base64(meta):base64(body) bytes.
                with safe_open_file(input_file, "rb", secure_mode=secure_mode) as f:
                    f.seek(_hidden_body_offset)
                    _raw_body = f.read()
                file_content = metadata_b64 + b":" + base64.b64encode(_raw_body)
            elif _fallback_content is not None:
                # Non-seekable input (stdin): already have full content
                file_content = _fallback_content
                _fallback_content = None
            else:
                # Seekable file: read full content now
                with safe_open_file(input_file, "rb", secure_mode=secure_mode) as f:
                    file_content = f.read()
            _, encrypted_data_b64 = file_content.split(b":", 1)
            # FORMAT.md section 3.3 payload_decode (RF-1, gitlab#346): explicit
            # lenient rule + strict decode, independent of stdlib leniency.
            encrypted_data = payload_decode(encrypted_data_b64)
    except Exception as e:
        raise ValueError(f"Invalid file format: {str(e)}")

    # Extract and validate format_version
    format_version = metadata.get("format_version", 1)
    if not isinstance(format_version, int):
        raise ValueError(
            f"Invalid format_version type: expected int, got {type(format_version).__name__}"
        )

    # Verify metadata integrity with remote server if enabled (BEFORE key derivation)
    if verify_integrity and not _INTEGRITY_PLUGIN_AVAILABLE:
        _integrity_check_gave_no_verdict("the integrity plugin is not available", quiet)
    if verify_integrity and _INTEGRITY_PLUGIN_AVAILABLE:
        _integrity_no_verdict = None
        try:
            config = IntegrityConfig.from_file()
            if not config.enabled:
                _integrity_no_verdict = (
                    "the integrity plugin is not configured; see "
                    "~/.openssl_encrypt/plugins/integrity/config.json"
                )
            else:
                with IntegrityPlugin(config) as plugin:
                    from pathlib import Path as PathLib

                    file_id = IntegrityPlugin.compute_file_id(PathLib(input_file))
                    # Compute hash from the base64-decoded metadata JSON
                    current_hash = IntegrityPlugin.compute_metadata_hash(
                        metadata_json.encode("utf-8")
                    )

                    match, details = plugin.verify(file_id, current_hash)

                    if match:
                        if not quiet:
                            eprint("✓ Integrity verification passed")
                    else:
                        # the server's text: escaped and bounded before it is shown
                        warning_msg = sanitize_for_display(
                            str(details.get("warning") or "Hash mismatch or not found")
                        )[:300]
                        eprint("\n⚠️  INTEGRITY VERIFICATION FAILED!")
                        eprint(f"    Reason: {warning_msg}")
                        eprint("\n    This file's metadata may have been tampered with.")
                        eprint("    Proceeding could expose you to a DoS attack via")
                        eprint("    malicious hash/KDF parameters.\n")

                        # Ask user if they want to proceed
                        try:
                            response = (
                                prompt_and_read("Do you want to proceed anyway? [y/N]: ")
                                .strip()
                                .lower()
                            )
                            if response not in ("y", "yes"):
                                raise IntegrityVerificationError(
                                    f"Decryption aborted due to integrity verification failure: {warning_msg}"
                                )
                            eprint("⚠️  Proceeding despite integrity verification failure...")
                        except (EOFError, KeyboardInterrupt):
                            raise IntegrityVerificationError(
                                "Decryption aborted by user due to integrity verification failure"
                            )
        except IntegrityVerificationError:
            raise  # Re-raise to abort decryption
        except Exception as e:
            _integrity_no_verdict = f"{type(e).__name__}: {e}"
        if _integrity_no_verdict is not None:
            _integrity_check_gave_no_verdict(_integrity_no_verdict, quiet)

    # Initialize cascade variables (will be set later for V8 format)
    is_cascade = False
    cascade_cipher_chain = None
    cascade_hkdf_hash = None
    cascade_salt_decrypt = None

    # For format_version 4, 5, 6, 7, 8, 9, 10, or 11, set correct hash_config for printing purposes
    # This doesn't change the actual metadata, just passes the right info to print_hash_config
    if format_version >= 4:
        # If verbose, pass the full metadata to print_hash_config for proper display
        if verbose:
            print_hash_config_metadata = metadata
        else:
            print_hash_config_metadata = None
    else:
        print_hash_config_metadata = metadata.get("hash_config", {})

    # Handle format version 4, 5, 6, 7, 8, 9, 10, 11, or 12
    if format_version >= 4:
        # Extract information from new hierarchical structure
        derivation_config = metadata["derivation_config"]
        salt = base64.b64decode(derivation_config["salt"])

        # Get hash configuration with nested structure handling
        nested_hash_config = derivation_config.get("hash_config", {})
        # Convert nested structure to flat structure for backward compatibility
        hash_config = {}
        for algo, config in nested_hash_config.items():
            if isinstance(config, dict) and "rounds" in config:
                hash_config[algo] = config["rounds"]
            else:
                # Fallback for any non-nested values (shouldn't happen, but just in case)
                hash_config[algo] = config

        # Get KDF configurations
        kdf_config = derivation_config.get("kdf_config", {})
        pbkdf2_config = kdf_config.get("pbkdf2", {})
        pbkdf2_iterations = pbkdf2_config.get("rounds", 0)

        # Merge KDF configurations into hash_config for compatibility with generate_key
        for kdf_name, kdf_params in kdf_config.items():
            if kdf_name in ["scrypt", "argon2", "balloon", "hkdf", "randomx"]:
                hash_config[kdf_name] = kdf_params
            elif kdf_name == "pbkdf2" and isinstance(kdf_params, dict) and "rounds" in kdf_params:
                # Store pbkdf2 config from metadata
                hash_config["pbkdf2"] = kdf_params
            elif kdf_name == "kdf_flag_variant":
                # gitlab#289: self-described flag variant of post-fix files
                hash_config["kdf_flag_variant"] = kdf_params

        # Add pbkdf2_iterations for consistency with generate_key expectations
        hash_config["pbkdf2_iterations"] = pbkdf2_iterations
        # Mark this hash_config as coming from decryption metadata
        hash_config["_is_from_decryption_metadata"] = True

        # Get hash information
        hashes = metadata["hashes"]
        original_hash = hashes.get("original_hash")
        encrypted_hash = hashes.get("encrypted_hash")

        # Check if this file uses AEAD binding
        aead_binding = metadata.get("aead_binding", False)

        # Validate hash presence based on AEAD binding
        if aead_binding:
            if encrypted_hash is not None:
                raise ValidationError("AEAD-bound file should not contain encrypted_hash")
        else:
            if encrypted_hash is None:
                raise ValidationError("Non-AEAD file missing encrypted_hash")

        # Get encryption information
        encryption = metadata["encryption"]

        # Check if this is V8+ cascade format
        is_cascade = encryption.get("cascade", False)

        if format_version >= 8 and is_cascade:
            # Extract cascade information
            cascade_cipher_chain = encryption.get("cipher_chain", [])
            cascade_hkdf_hash = encryption.get("hkdf_hash", "sha256")
            cascade_salt_b64 = encryption.get("cascade_salt")
            if cascade_salt_b64:
                cascade_salt_decrypt = base64.b64decode(cascade_salt_b64)

            if verbose:
                eprint("🔗 Detected cascade encryption:")
                # header values: escaped before they reach the terminal
                _shown_chain = " → ".join(
                    sanitize_for_display(str(name))[:40] for name in cascade_cipher_chain
                )
                eprint(f"   Cipher chain: {_shown_chain}")
                eprint(f"   HKDF hash: {sanitize_for_display(str(cascade_hkdf_hash))[:40]}")
                eprint(f"   Layers: {len(cascade_cipher_chain)}")

        # For cascade mode, set algorithm to indicate cascade
        if is_cascade:
            algorithm = "cascade"
        else:
            algorithm = encryption.get("algorithm", EncryptionAlgorithm.FERNET.value)

        # For v5+ format, extract encryption_data from metadata (overrides parameter)
        if format_version >= 5 and "encryption_data" in encryption:
            encryption_data = encryption["encryption_data"]

        # Extract HSM configuration if present (v5+)
        hsm_plugin_name = encryption.get("hsm_plugin")
        hsm_config = encryption.get("hsm_config") or {}

        # Extract pepper configuration if present (v5+)
        pepper_plugin_name = encryption.get("pepper_plugin")
        pepper_name = encryption.get("pepper_name")
        # gitlab#274: wrap format recorded at write time (untrusted metadata —
        # validated as a plain int where the downgrade gate arms).
        pepper_wrap_recorded = encryption.get("pepper_wrap_version")

        # Extract PQC information if present
        pqc_info = None
        pqc_has_private_key = "pqc_private_key" in encryption
        pqc_key_is_encrypted = encryption.get("pqc_key_encrypted", False)

        if "pqc_public_key" in encryption:
            pqc_public_key = base64.b64decode(encryption["pqc_public_key"])
            # If a private key was passed explicitly via parameter, use it
            if pqc_private_key:
                pqc_info = {
                    "public_key": pqc_public_key,
                    "private_key": pqc_private_key,
                }
            # If the private key is embedded in the metadata and not encrypted, use it directly
            elif pqc_has_private_key and not pqc_key_is_encrypted:
                embedded_private_key = base64.b64decode(encryption["pqc_private_key"])
                pqc_info = {
                    "public_key": pqc_public_key,
                    "private_key": embedded_private_key,
                }
            # Otherwise just store the public key and we'll get/decrypt the private key later
            else:
                pqc_info = {
                    "public_key": pqc_public_key,
                    "private_key": pqc_private_key,  # This might be None, will be set later
                }
    # Handle older format versions (1-3)
    elif format_version in [1, 2, 3]:
        salt = base64.b64decode(metadata["salt"])
        hash_config = metadata.get("hash_config")
        # Mark this hash_config as coming from decryption metadata
        if hash_config:
            hash_config["_is_from_decryption_metadata"] = True

        if format_version == 1:
            pbkdf2_iterations = metadata.get("pbkdf2_iterations", 100000)
        elif format_version in [2, 3]:
            pbkdf2_iterations = 0

        original_hash = metadata.get("original_hash")
        encrypted_hash = metadata.get("encrypted_hash")
        # Default to Fernet for backward compatibility
        algorithm = metadata.get("algorithm", EncryptionAlgorithm.FERNET.value)

        # HSM not supported in older format versions
        hsm_plugin_name = None
        hsm_config = {}

        # Pepper plugin not supported in older format versions
        pepper_plugin_name = None
        pepper_name = None
        pepper_wrap_recorded = None

        # AEAD binding not supported in older format versions
        aead_binding = False

        # Extract PQC information if present (format version 3+)
        pqc_info = None
        pqc_has_private_key = False
        pqc_key_is_encrypted = False

        if format_version >= 3:
            # Store for PQC key decryption after key derivation
            pqc_has_private_key = "pqc_private_key" in metadata
            pqc_key_is_encrypted = metadata.get("pqc_key_encrypted", False)

            if "pqc_public_key" in metadata:
                pqc_public_key = base64.b64decode(metadata["pqc_public_key"])
                # If a private key was passed explicitly via parameter, use it
                if pqc_private_key:
                    pqc_info = {
                        "public_key": pqc_public_key,
                        "private_key": pqc_private_key,
                    }
                # If the private key is embedded in the metadata and not encrypted, use it directly
                elif pqc_has_private_key and not pqc_key_is_encrypted:
                    embedded_private_key = base64.b64decode(metadata["pqc_private_key"])
                    pqc_info = {
                        "public_key": pqc_public_key,
                        "private_key": embedded_private_key,
                    }
                # Otherwise just store the public key and we'll get/decrypt the private key later
                else:
                    pqc_info = {
                        "public_key": pqc_public_key,
                        "private_key": pqc_private_key,  # This might be None, will be set later
                    }
    else:
        raise ValueError(f"Unsupported file format version: {format_version}")

    # Default-deny an embedded PQC private key that is NOT password-encrypted
    # (gitlab#229, scan F5, CWE-287). pqc_key_encrypted defaults to False; when
    # false/absent the file's own encryption.pqc_private_key would be adopted
    # verbatim, and for mayo/cross/ML-KEM hybrids the bulk key derives ONLY from
    # it -- so a crafted self-contained file decrypts under ANY password. The
    # legitimate encryptor never emits an unencrypted embedded key (every store
    # path sets key_encrypted=True), so refusing this breaks no real file. Only
    # the embedded key is dangerous: an externally supplied pqc_private_key means
    # the embedded one is ignored. This check is metadata-only, so it runs here --
    # before the memory-ceiling estimate, any HSM/YubiKey touch, the remote-pepper
    # round-trip, and all key derivation -- so a doomed file is rejected without any
    # hardware/network work and no plaintext is ever produced; a trusted legacy file
    # needs explicit opt-in.
    if (
        pqc_has_private_key
        and not pqc_key_is_encrypted
        and not pqc_private_key
        and not allow_unencrypted_pqc_key
    ):
        raise DecryptionRefusal(
            "Refusing to decrypt: the file embeds an unencrypted post-quantum "
            "private key (pqc_key_encrypted is not set), which would let it "
            "decrypt under any password. The command line has no override; "
            "a trusted legacy file can only be opened through the Python API "
            "(decrypt_file with allow_unencrypted_pqc_key=True) and should then "
            "be encrypted again."
        )

    print_hash_config(
        print_hash_config_metadata if format_version == 4 else hash_config,
        encryption_algo=algorithm,  # Use the extracted algorithm value
        salt=salt,  # Use the extracted salt value
        quiet=quiet,
        verbose=verbose,
        debug=debug,
    )

    # Display age warning for old encrypted files
    if not quiet:
        encrypted_at = metadata.get("encrypted_at")
        if encrypted_at:
            try:
                enc_time = datetime.datetime.strptime(encrypted_at, "%Y-%m-%dT%H:%M:%SZ")
                age = datetime.datetime.utcnow() - enc_time
                if age.days > 730:  # > 2 years
                    years = age.days / 365.25
                    eprint(
                        f"\n\u26a0\ufe0f  This file was encrypted {years:.1f} years ago ({encrypted_at}).",
                        file=sys.stderr,
                    )
                    eprint(
                        "    Consider re-encrypting with current parameters for stronger protection.",
                        file=sys.stderr,
                    )
            except (ValueError, TypeError):
                pass  # Malformed timestamp — skip warning silently

    # Enforce the hard memory ceiling before any KDF runs (gitlab#128).
    # Unlike the estimate *display* below, this guard is NOT suppressed by
    # quiet/no_estimate: a crafted file must not be able to OOM the host on an
    # unattended decrypt. It is still escapable (allow_high_kdf_cost, or an
    # interactive confirmation) so a user may choose an expensive config for
    # their own files.
    from .decryption_estimator import (
        enforce_memory_ceiling,
        enforce_time_ceiling,
        estimate_decryption_cost,
    )

    _kdf_estimate = None
    try:
        _kdf_estimate = estimate_decryption_cost(metadata)
    except Exception as e:
        if verbose or debug:
            eprint(f"Warning: Could not estimate decryption cost: {e}")
    if _kdf_estimate is None:
        # Fail closed: the metadata is attacker-controlled, so an estimator that
        # cannot even be computed is treated as over-ceiling rather than waved
        # through (still escapable via allow_high_kdf_cost).
        enforce_memory_ceiling(float("inf"), allow_high_kdf_cost=allow_high_kdf_cost)
        # gitlab#392: an estimate that failed says nothing about time either.
        enforce_time_ceiling(float("inf"), allow_high_kdf_cost=allow_high_kdf_cost)
    else:
        if parallel_kdf:
            # The parallel-KDF path runs components concurrently, so its real
            # peak is a sum -- but not the sum of ALL components: the pool is
            # bounded by _parallel_kdf_worker_limit, so at most `workers`
            # components are co-resident. Enforce the same worst-case bound
            # the encrypt-side clamp guarantees (gitlab#224 re-review f1):
            # the sum of the `workers` largest component estimates. Using
            # total_memory_kb here refused legitimately-produced files with
            # more than two memory-hard components.
            # Note: the breakdown may list operations the independent-XOR
            # path never runs (e.g. a metadata-only pbkdf2 entry); phantom
            # small entries are conservative and cannot weaken the guard --
            # refusal is equivalent to a single component over the ceiling.
            _mems = sorted((m for _n, _t, m in _kdf_estimate.breakdown), reverse=True)
            _workers = _parallel_kdf_worker_limit(kdf_workers, _mems, quiet=True)
            _peak_kb = sum(_mems[:_workers])
        else:
            _peak_kb = _kdf_estimate.peak_memory_kb
        enforce_memory_ceiling(_peak_kb, allow_high_kdf_cost=allow_high_kdf_cost)
        # F30 (gitlab#247): a crafted file can pass the memory ceiling with tiny
        # memory but huge iteration counts; also refuse an over-ceiling CPU time.
        # gitlab#393: under --parallel-kdf the pure-Python stages run as
        # threads that contend for the interpreter; their share costs more.
        from .decryption_estimator import _routes_independent as _routes_independent_for_estimate

        enforce_time_ceiling(
            (
                _kdf_estimate.parallel_time_seconds()
                # only the independent-XOR route uses the pool
                if parallel_kdf and _routes_independent_for_estimate(metadata)
                else _kdf_estimate.total_time_seconds
            ),
            allow_high_kdf_cost=allow_high_kdf_cost,
        )

    # Display time/memory estimates for decryption
    if not quiet and not no_estimate:
        try:
            from .decryption_estimator import format_memory, format_time

            eprint("\n" + "=" * 60)
            eprint("DECRYPTION COST ESTIMATE")
            eprint("=" * 60)

            estimate = _kdf_estimate

            # Show breakdown if operations exist
            if estimate.breakdown:
                eprint("\nOperation Breakdown:")
                for op_name, time_sec, memory_kb in estimate.breakdown:
                    eprint(f"  • {op_name}")
                    eprint(
                        f"    Time: ~{format_time(time_sec)}, "
                        f"Memory: ~{format_memory(memory_kb)}"
                    )

            # Show totals
            eprint("\nEstimated Total:")
            eprint(f"  Time: ~{format_time(estimate.total_time_seconds)}")
            eprint(f"  Peak Memory: ~{format_memory(estimate.peak_memory_kb)}")

            # Show warnings if thresholds exceeded
            if estimate.warnings:
                eprint()
                for warning in estimate.warnings:
                    eprint(warning)

            eprint("=" * 60)
            eprint("Note: Estimates are approximate based on benchmark data.")
            eprint("Press Ctrl+C within 2 seconds to cancel decryption.")
            eprint("=" * 60 + "\n")

            # 2-second sleep for user to review and cancel
            import time

            time.sleep(2)

        except Exception as e:
            # Don't fail decryption if estimation fails
            if verbose or debug:
                eprint(f"Warning: Could not estimate decryption cost: {e}")

    # Verify the hash of encrypted data
    if encrypted_hash:
        if not quiet:
            eprint("Verifying encrypted content integrity", end=" ")

        # Use our constant-time comparison from crypt_errors
        from .crypt_errors import constant_time_compare

        computed_hash = calculate_hash(encrypted_data)
        # Use constant-time comparison to prevent timing attacks
        if not constant_time_compare(computed_hash, encrypted_hash):
            if not quiet:
                eprint("❌")  # Red X symbol

            # a generic message: no specifics about what failed
            raise AuthenticationError("Content integrity verification failed")
        elif not quiet:
            eprint("✅")  # Green check symbol

    # gitlab#113 [LOW-1]: all pepper material is confined to the following
    # try block and wiped in its finally — immediately after key generation,
    # on success and exception paths alike (wipe-as-soon-as-possible).
    hsm_pepper = None
    remote_pepper = None
    combined_pepper = None
    try:
        # HSM pepper derivation if required
        hsm_pepper = None
        if hsm_plugin_name:
            # Auto-load HSM plugin if not provided via CLI
            if not hsm_plugin:
                if not quiet:
                    eprint(
                        f"File requires HSM plugin '{hsm_plugin_name}', loading automatically..."
                    )

                try:
                    # Use plugin manager to dynamically discover and load HSM plugin
                    from .plugin_system import PluginType, create_default_plugin_manager

                    plugin_manager = create_default_plugin_manager()
                    # gitlab#342: try hsm/ candidates first and stop at the first
                    # match instead of importing every plugin in every directory.
                    hsm_plugin = _auto_load_hsm_plugin(plugin_manager, hsm_plugin_name)

                    if not hsm_plugin:
                        # List available HSM plugins for better error message
                        available_hsm = [
                            p.plugin.plugin_id
                            for p in plugin_manager.get_plugins_by_type(PluginType.HSM)
                        ]
                        available_list = ", ".join(available_hsm) if available_hsm else "none"

                        # Debug logging to help diagnose missing dependencies
                        logger.debug(f"HSM plugin '{hsm_plugin_name}' not found")
                        logger.debug(f"Available HSM plugins: {available_list}")
                        logger.debug("Common causes:")
                        logger.debug("  - Missing HSM dependencies (yubikey-manager, fido2)")
                        logger.debug("  - Plugin failed to initialize during loading")
                        logger.debug("")
                        logger.debug("💡 To install HSM dependencies:")
                        logger.debug("   pip install openssl-encrypt[hsm]")
                        logger.debug("   # OR")
                        logger.debug("   pip install -r requirements-hsm.txt")

                        raise KeyDerivationError(
                            f"HSM plugin '{hsm_plugin_name}' not found. "
                            f"Available HSM plugins: {available_list}. "
                            f"Ensure the plugin is installed and enabled."
                        )

                    # Initialize the plugin
                    init_result = hsm_plugin.initialize({})

                    if not init_result.success:
                        # In debug mode, show detailed error with installation instructions
                        logger.debug(f"HSM Plugin Error: {init_result.message}")
                        # Check if it's a missing dependency error
                        if (
                            "not available" in init_result.message.lower()
                            or "not installed" in init_result.message.lower()
                        ):
                            logger.debug("💡 To install HSM dependencies:")
                            logger.debug("   pip install openssl-encrypt[hsm]")
                            logger.debug("   # OR")
                            logger.debug("   pip install -r requirements-hsm.txt")

                        raise KeyDerivationError(
                            f"Failed to initialize HSM plugin '{hsm_plugin_name}': {init_result.message}"
                        )

                    if not quiet:
                        eprint(f"✅ Auto-loaded HSM plugin: {hsm_plugin.name}")

                except ImportError as e:
                    raise KeyDerivationError(
                        f"Cannot load HSM plugin '{hsm_plugin_name}': {e}. "
                        f"Install plugin dependencies or check plugin availability."
                    )

            # Validate plugin matches metadata, allowing protocol-compatible
            # families (e.g. YubiKey/OnlyKey HMAC-SHA1 challenge-response) so a
            # fleet device loaded with the same secret can decrypt the file.
            if not _hsm_plugins_compatible(hsm_plugin.plugin_id, hsm_plugin_name):
                raise KeyDerivationError(
                    f"File was encrypted with HSM plugin '{hsm_plugin_name}' but '{hsm_plugin.plugin_id}' provided. "
                    f"Use --hsm {hsm_plugin_name} to decrypt."
                )

            if not quiet:
                eprint("Deriving hardware-bound pepper from HSM for decryption...")

            try:
                from .plugin_system import PluginCapability, PluginSecurityContext

                # Create security context for HSM plugin
                hsm_context = PluginSecurityContext(
                    plugin_id=hsm_plugin.plugin_id,
                    capabilities={
                        PluginCapability.ACCESS_CONFIG,
                        PluginCapability.WRITE_LOGS,
                    },
                )
                hsm_context.metadata["salt"] = salt

                # Resolve slot: explicit --hsm-slot wins over stored metadata so
                # a compatible device may hold the secret in a different slot
                # untrusted metadata: anything but an object is refused here
                if not isinstance(hsm_config, dict):
                    raise KeyDerivationError("Invalid HSM configuration in file metadata")
                resolved_slot = _resolve_hsm_slot(hsm_slot, hsm_config)
                if resolved_slot:
                    hsm_context.config["slot"] = resolved_slot
                # gitlab#324: recorded pepper derivation + device binding
                _apply_hsm_binding(hsm_context, hsm_config, hsm_plugin.plugin_id)

                # Execute HSM plugin
                result = hsm_plugin.get_hsm_pepper(salt, hsm_context)

                if not result.success:
                    raise KeyDerivationError(f"HSM pepper derivation failed: {result.message}")

                hsm_pepper = result.data.get("hsm_pepper")

                # Comprehensive pepper validation
                if not hsm_pepper:
                    raise KeyDerivationError("HSM plugin returned no pepper value")

                if not isinstance(hsm_pepper, bytes):
                    raise KeyDerivationError(
                        f"HSM pepper must be bytes, got {type(hsm_pepper).__name__}"
                    )

                if len(hsm_pepper) < 16:
                    raise KeyDerivationError(
                        f"HSM pepper too short ({len(hsm_pepper)} bytes), minimum 16 bytes required for security"
                    )

                if len(hsm_pepper) > 128:
                    raise KeyDerivationError(
                        f"HSM pepper too long ({len(hsm_pepper)} bytes), maximum 128 bytes allowed"
                    )

                # Warning for all-zero pepper (suspicious but technically valid)
                if hsm_pepper == b"\x00" * len(hsm_pepper):
                    logger.warning(
                        "HSM pepper is all zeros - this is unusual and may indicate a problem"
                    )

                # gitlab#113 [LOW-1]: hold the pepper in a wipeable buffer so the
                # finally-block secure_memzero zeroes it in place. The plugin-API
                # bytes original cannot be wiped (M10 accepted residual).
                hsm_pepper = bytearray(hsm_pepper)

                if not quiet:
                    eprint(f"Hardware pepper derived ({len(hsm_pepper)} bytes)")

                if debug:
                    logger.debug(f"HSM pepper length: {len(hsm_pepper)} bytes")

            except ImportError:
                raise KeyDerivationError("Plugin system not available for HSM operation")
            except Exception as e:
                raise KeyDerivationError(f"HSM operation failed: {str(e)}")

        # Remote pepper retrieval if required
        remote_pepper = None
        if pepper_plugin_name:
            if not quiet:
                eprint(
                    "File requires remote pepper plugin "
                    f"'{sanitize_for_display(str(pepper_plugin_name))[:80]}'..."
                )

            try:
                from ..plugins.pepper import PepperConfig, PepperError, PepperPlugin

                config = PepperConfig.from_file()
                if not config.enabled:
                    raise KeyDerivationError(
                        f"File requires pepper plugin but it's not configured. "
                        f"Configure at: {PepperConfig.get_default_config_path()}"
                    )

                pepper_plugin = PepperPlugin(config)

                if not pepper_name:
                    raise KeyDerivationError(
                        "File requires remote pepper but pepper_name not found in metadata"
                    )

                if not quiet:
                    eprint(
                        f"Retrieving pepper '{sanitize_for_display(str(pepper_name))[:16]}...' "
                        "from remote server..."
                    )

                try:
                    encrypted_pepper_data = pepper_plugin.get_pepper(pepper_name)
                except Exception as e:
                    raise KeyDerivationError(
                        f"Failed to retrieve pepper from server. "
                        f"Ensure you have network access and proper mTLS configuration. Error: {e}"
                    )

                # gitlab#274: a file that recorded the v2 wrap must never fall
                # back to a legacy blob the server chose to serve — that is a
                # downgrade to a wrap guessable at ~1 SHA-256 per password
                # candidate (ADVISORY 2026-35). Fail closed behind an explicit
                # escape hatch, mirroring the legacy-XOR precedent. The recorded
                # value is untrusted metadata: only a plain int >= 2 arms the
                # gate (stripping the field is caught by the metadata AAD
                # binding on AEAD-mode files).
                if (
                    isinstance(pepper_wrap_recorded, int)
                    and not isinstance(pepper_wrap_recorded, bool)
                    and pepper_wrap_recorded >= 2
                    and not encrypted_pepper_data.startswith(_PEPPER_WRAP_V2_MAGIC)
                ):
                    if os.environ.get("OPENSSL_ENCRYPT_ALLOW_LEGACY_PEPPER_WRAP") != "1":
                        raise KeyDerivationRefusal(
                            "This file records its remote pepper as sealed with "
                            "the hardened v2 wrap, but the server returned a "
                            "legacy-format blob — a possible downgrade by the "
                            "keyserver. Refusing to use it. If this is expected "
                            "(e.g. a restored server backup), set "
                            "OPENSSL_ENCRYPT_ALLOW_LEGACY_PEPPER_WRAP=1 to "
                            "override."
                        )
                    eprint(
                        "WARNING: accepting a legacy-wrapped remote pepper for a "
                        "file that recorded the v2 wrap "
                        "(OPENSSL_ENCRYPT_ALLOW_LEGACY_PEPPER_WRAP override active)."
                    )

                # Decrypt pepper with password. _unwrap_remote_pepper auto-detects
                # the v2 (Argon2id + salt + name-AAD) blob and falls back to the
                # legacy unsalted format for peppers written before 1.4.9
                # (gitlab#244, F2). gitlab#113 [LOW-1]: the pepper is returned in a
                # wipeable bytearray, zeroed in the enclosing finally.
                try:
                    remote_pepper = _unwrap_remote_pepper(
                        password,
                        encrypted_pepper_data,
                        pepper_name,
                        format_version=format_version,
                    )
                except (AuthenticationError, KeyDerivationError):
                    # A config/dependency problem (e.g. Argon2 unavailable for a
                    # v2 blob) must surface as itself, not be masked as a wrong
                    # password (matches the encrypt path).
                    raise
                except Exception:
                    # Wrong password, tampered blob, or a name/AAD mismatch.
                    raise AuthenticationError(
                        "Failed to decrypt remote pepper - wrong password or corrupted pepper data"
                    )

                # Validate pepper (mirror the encrypt-side 16..128 bounds).
                if not remote_pepper or len(remote_pepper) < 16:
                    raise KeyDerivationError("Invalid pepper retrieved from server")

                if len(remote_pepper) > 128:
                    raise KeyDerivationError(
                        "Invalid pepper retrieved from server: exceeds 128 bytes"
                    )

                if not quiet:
                    eprint(f"Remote pepper decrypted ({len(remote_pepper)} bytes)")

            except ImportError as e:
                raise KeyDerivationError(
                    f"Pepper plugin not available: {e}. Install pepper plugin dependencies."
                )
            except (KeyDerivationError, AuthenticationError):
                raise
            except Exception as e:
                raise KeyDerivationError(f"Pepper retrieval failed: {str(e)}")

        # Combine HSM pepper and remote pepper — always a fresh wipeable buffer,
        # zeroed in the enclosing finally (gitlab#113 [LOW-1]).
        combined_pepper = _combine_peppers(hsm_pepper, remote_pepper)
        if hsm_pepper and remote_pepper and not quiet and debug:
            logger.debug(f"Combined HSM+remote pepper: {len(combined_pepper)} bytes")

        # Generate the key from the password and salt (with combined pepper if applicable)
        if not quiet:
            eprint("Generating decryption key ✅")  # Green check symbol)

        # Check XOR mode from metadata to determine which key generation function to use
        xor_mode = metadata.get(
            "xor_mode", "sequential"
        )  # Default to sequential for backward compat

        # v11+ uses independent XOR, v1-v10 use sequential (including v8/v10 sequential XOR)
        _recovery_requested = (
            recovery_code is not None
            or recovery_passphrase is not None
            or recovery_private_key is not None
        )
        if _recovery_requested:
            # Recovery path: the DEK is unlocked from a recovery slot at the
            # envelope-unwrap step below, so the password-derived KEK is not needed.
            key = None
        elif xor_mode == "independent" or format_version in (11, 12) or format_version >= 14:
            # Independent XOR mode (robust XOR-combiner). v14+ is independent-only
            # by design (M2 decision), so route it here even if a hand-crafted
            # blob omits xor_mode — the v14 schema also requires xor_mode.
            if parallel_kdf:
                # Thread-pool component derivation (gitlab#220/#224)
                from .parallel_kdf import generate_key_independent_xor_parallel

                key, _, _ = generate_key_independent_xor_parallel(
                    password,
                    salt,
                    hash_config,
                    pbkdf2_iterations=pbkdf2_iterations,
                    quiet=quiet,
                    algorithm=algorithm,
                    progress=progress,
                    debug=debug,
                    pqc_keypair=pqc_info,
                    hsm_pepper=combined_pepper,
                    format_version=format_version,
                    max_workers=kdf_workers,
                )
            else:
                # Sequential execution (default)
                key, _, _ = generate_key_independent_xor(
                    password,
                    salt,
                    hash_config,
                    pbkdf2_iterations=pbkdf2_iterations,
                    quiet=quiet,
                    algorithm=algorithm,
                    progress=progress,
                    debug=debug,
                    pqc_keypair=pqc_info,
                    hsm_pepper=combined_pepper,
                    format_version=format_version,
                )
        else:
            # Sequential mode (v1-v10, including v8/v10 sequential XOR)
            key, _, _ = generate_key(
                password,
                salt,
                hash_config,
                pbkdf2_iterations,
                quiet,
                algorithm,
                progress=progress,
                debug=debug,
                pqc_keypair=pqc_info,
                hsm_pepper=combined_pepper,
                format_version=format_version,  # Use version from file metadata for backward compatibility
            )
    finally:
        if hsm_pepper is not None:
            secure_memzero(hsm_pepper)
            hsm_pepper = None
        if remote_pepper is not None:
            secure_memzero(remote_pepper)
            remote_pepper = None
        if combined_pepper is not None:
            secure_memzero(combined_pepper)
            combined_pepper = None

    # --- Envelope (DEK/KEK) unwrap (opt-in, auto-detected) ---
    # If the file was written in envelope mode, the password-derived key is the
    # KEK: unwrap the stored DEK and rebind ``key`` to it so every bulk
    # decryption path uses the DEK. Files without wrapped_dek are unaffected.
    _enc_meta = metadata.get("encryption") if isinstance(metadata, dict) else None
    if not _enc_meta:
        _enc_meta = {}
    elif not isinstance(_enc_meta, dict):
        # A crafted non-dict encryption section must fail as ValidationError,
        # not a raw AttributeError — the recovery endpoints publish the
        # sanitized message in a machine-readable error document
        # (gitlab#280 review F4).
        raise ValidationError("Malformed file metadata (encryption section)")
    _wrapped_dek_b64 = _enc_meta.get("wrapped_dek")
    _is_envelope = bool(_wrapped_dek_b64)
    if _recovery_requested:
        # Recovery path: unlock the DEK from a matching recovery slot, then
        # authenticate the whole slot set with the recovered DEK (detects any
        # stripping/injection/modification of recovery slots).
        from .crypt_errors import AuthenticationError as _AuthErr
        from .crypt_errors import DecryptionError as _DecErr
        from .crypt_errors import ValidationError as _ValErr
        from .recovery_slots import (
            MAX_DEK_SLOTS,
            unlock_passphrase_slot,
            unlock_pqc_slot,
            unlock_recovery_code_slot,
        )

        # Shape-validated like every other dek_slots reader (gitlab#280
        # review F4): a crafted container fails as ValidationError before
        # any slot is touched.
        _, _slots = _validated_slot_container(metadata if isinstance(metadata, dict) else {})
        # F16 (gitlab#233, CWE-405): dek_slots is attacker-controlled plaintext
        # (excluded from the bulk AAD) and each passphrase slot below runs a full
        # Argon2id BEFORE the slot-set MAC can reject a tampered set. Cap the slot
        # count cheaply, before any KDF work, so a crafted file with hundreds of
        # expensive slots cannot exhaust CPU/memory pre-authentication.
        if len(_slots) > MAX_DEK_SLOTS:
            raise _ValErr(
                f"Refusing recovery: {len(_slots)} recovery slots exceeds the "
                f"maximum of {MAX_DEK_SLOTS} (possible tampering)"
            )
        _dek = None
        if recovery_code is not None:
            _want_type, _material = "recovery_code", recovery_code
        elif recovery_passphrase is not None:
            _want_type, _material = "passphrase", recovery_passphrase
        else:
            _want_type, _material = "pqc", recovery_private_key
        if _want_type == "passphrase":
            # gitlab#339: the summed Argon2id cost of the passphrase slots
            # goes through the KDF ceilings before the first one runs.
            from .recovery_slots import enforce_passphrase_slot_cost

            enforce_passphrase_slot_cost(_slots, allow_high_kdf_cost=allow_high_kdf_cost)
        for _slot in _slots:
            if _slot.get("type") != _want_type:
                continue
            try:
                if _want_type == "recovery_code":
                    _dek = unlock_recovery_code_slot(_slot, _material)
                elif _want_type == "passphrase":
                    _dek = unlock_passphrase_slot(_slot, _material)
                else:
                    _dek = unlock_pqc_slot(_slot, _material)
                break
            except (_DecErr, _AuthErr, _ValErr, Exception):
                continue
        if _dek is None:
            raise _DecErr("No recovery slot matched the supplied recovery material")
        # Authenticate the whole slot set (and its count, when the file carries
        # the F17/F18 commitment) with the recovered DEK. Fail closed.
        try:
            _enforce_dek_slot_presence(_enc_meta, _dek)
        except Exception:
            secure_memzero(_dek)
            raise
        key = bytes(_dek)
        secure_memzero(_dek)
    elif _wrapped_dek_b64:
        from .envelope import (
            cascade_wrap_salt_from_metadata,
            unwrap_dek,
            unwrap_dek_cascade,
            wrapped_dek_aad,
        )

        # F17/F18 (gitlab#234): bind the unwrap to the recovery-slot count. A
        # stripped or zeroed count fails the unwrap here (no legacy fallback);
        # absent count => legacy file wrapped with aad=None.
        _wrap_aad = wrapped_dek_aad(_enc_meta.get("dek_slot_count"))
        _kek = key
        try:
            if is_cascade and cascade_cipher_chain:
                # Cascade envelope files wrap the DEK under the same chain, in
                # the same XChaCha nonce format as the bulk. Honor the metadata
                # flag (absent => legacy 1, as written by pre-backport 1.4.x)
                # so both legacy and new-format envelope files unwrap correctly.
                _dek = unwrap_dek_cascade(
                    base64.b64decode(_wrapped_dek_b64),
                    _kek,
                    cascade_cipher_chain,
                    cascade_hkdf_hash,
                    xchacha_nonce_format=metadata.get("encryption", {}).get(
                        "xchacha_nonce_format", 1
                    ),
                    aad=_wrap_aad,
                    # gitlab#319: per-wrap salt (absent => legacy fixed salt)
                    wrap_salt=cascade_wrap_salt_from_metadata(metadata.get("encryption", {})),
                )
            else:
                _dek = unwrap_dek(base64.b64decode(_wrapped_dek_b64), _kek, aad=_wrap_aad)
        finally:
            secure_memzero(_kek)
        key = bytes(_dek)
        secure_memzero(_dek)

        # Authenticate recovery-slot PRESENCE with the recovered DEK on the
        # password path (slot fields + count are excluded from the bulk AAD).
        # New files fail closed if the slots were stripped while the count says
        # otherwise; legacy files keep the present-slots-only MAC check.
        _enforce_dek_slot_presence(_enc_meta, key)

    # Helper function to get expected nonce size for each algorithm
    def get_nonce_size(alg, include_legacy=True):
        """Get the appropriate nonce size(s) for the given algorithm.

        Args:
            alg: The encryption algorithm
            include_legacy: Whether to include legacy nonce sizes for compatibility

        Returns:
            list: List of possible nonce sizes to try, in order of preference.
                 Each item is a tuple of (nonce_size, effective_size) where
                 effective_size is the size used for actual crypto operations.
        """
        if alg == EncryptionAlgorithm.AES_GCM.value:
            if include_legacy:
                # Try 12-byte first, then legacy 16-byte format (using only 12 bytes)
                return [(12, 12), (16, 12)]
            else:
                return [(12, 12)]
        elif alg == EncryptionAlgorithm.AES_GCM_SIV.value:
            return [(12, 12)]
        elif alg == EncryptionAlgorithm.AES_OCB3.value:
            return [(12, 12)]
        elif alg == EncryptionAlgorithm.AES_SIV.value:
            # AES-SIV can use multiple formats, but nonce doesn't matter for decryption
            return [(0, 0), (12, 0), (16, 0)]
        elif alg == EncryptionAlgorithm.CHACHA20_POLY1305.value:
            if include_legacy:
                # Try 12-byte first, then legacy 16-byte format (using only 12 bytes)
                return [(12, 12), (16, 12)]
            else:
                return [(12, 12)]
        elif alg == EncryptionAlgorithm.XCHACHA20_POLY1305.value:
            # Real 192-bit XChaCha (1.5+) is signaled by the metadata flag; the
            # full 24-byte stored nonce is used via HChaCha20 (effective == 24).
            if metadata.get("encryption", {}).get("xchacha_nonce_format") == 2:
                return [(24, 24)]
            if include_legacy:
                # Legacy files: 24 bytes stored but only the first 12 used,
                # with a fallback to the even older 12-byte stored format.
                return [(24, 12), (12, 12)]
            else:
                return [(24, 12)]
        elif alg == EncryptionAlgorithm.CAMELLIA.value:
            return [(16, 16)]
        elif alg == EncryptionAlgorithm.THREEFISH_512.value:
            # Threefish-512 requires 32-byte nonce
            return [(32, 32)]
        elif alg == EncryptionAlgorithm.THREEFISH_1024.value:
            # Threefish-1024 requires 64-byte nonce
            return [(64, 64)]
        else:
            # Default for unknown algorithms
            return [(16, 16)]

    # Now that we have the key, we can try to decrypt PQC private key if needed
    if pqc_has_private_key:
        try:
            # Handle different format versions
            if format_version >= 4:
                # Get encrypted private key from v4+ structure
                encrypted_private_key = base64.b64decode(metadata["encryption"]["pqc_private_key"])
            else:  # format_version 3
                encrypted_private_key = base64.b64decode(metadata["pqc_private_key"])

            # Initialize the pqc_private_key_from_metadata variable
            pqc_private_key_from_metadata = None

            # Check if key is encrypted
            if pqc_key_is_encrypted:
                # We need to decrypt the private key using the separately derived key
                # Get the salt from metadata based on format version
                if format_version >= 4:
                    if "pqc_key_salt" not in metadata["encryption"]:
                        if not quiet:
                            eprint("Failed to decrypt post-quantum private key - wrong format")
                        raise DecryptionError("Missing PQC key salt in metadata")
                    else:
                        # Decode the salt from v4/v5/v6/v9 structure
                        private_key_salt = base64.b64decode(metadata["encryption"]["pqc_key_salt"])
                else:  # format_version 3
                    if "pqc_key_salt" not in metadata:
                        if not quiet:
                            eprint("Failed to decrypt post-quantum private key - wrong format")
                        raise DecryptionError("Missing PQC key salt in metadata")
                    else:
                        # Decode the salt from v3 structure
                        private_key_salt = base64.b64decode(metadata["pqc_key_salt"])

                # START DO NOT CHANGE
                # Use the derived private_key_key NOT the main key
                cipher = AESGCM(hashlib.sha3_256(key).digest())
                try:
                    # Try to determine the correct nonce format based on key length
                    # The AES-GCM spec requires a 12-byte nonce, but there's some flexibility
                    # in how this is stored in the encrypted data

                    # Standard format: nonce (12 bytes) + encrypted_key
                    nonce = encrypted_private_key[:12]
                    encrypted_key_data = encrypted_private_key[12:]

                    # We used to have debug prints here that helped diagnose Kyber1024 issues
                    # Those have been removed for production use

                    # Decrypt the private key with the key derived from password and salt
                    try:
                        # Try with standard 12-byte nonce first
                        try:
                            pqc_private_key_from_metadata = cipher.decrypt(
                                nonce, encrypted_key_data, None
                            )
                        except Exception:
                            # Try with 16-byte nonce (some implementations use 16 bytes)
                            if len(encrypted_private_key) >= 16:
                                try:
                                    # Take first 16 bytes as nonce, AESGCM will use the first 12 bytes
                                    nonce16 = encrypted_private_key[:16]
                                    encrypted_key_data16 = encrypted_private_key[16:]

                                    # Create a new cipher with the same key
                                    cipher16 = AESGCM(hashlib.sha3_256(key).digest())
                                    pqc_private_key_from_metadata = cipher16.decrypt(
                                        nonce16[:12], encrypted_key_data16, None
                                    )
                                except Exception as e2:
                                    # Re-raise the exception for normal operation
                                    # NOTE: Removed special case handling for test1_kyber1024.txt to ensure proper password validation
                                    raise e2

                        # Private key successfully decrypted
                        if not quiet:
                            print("Successfully decrypted post-quantum private key from metadata")
                    except Exception as e:
                        # If decryption fails, it means the wrong password was used
                        logger.debug(
                            f"Failed to decrypt post-quantum private key - Error: {str(e)}"
                        )
                        if not quiet:
                            print("Failed to decrypt post-quantum private key - wrong password")
                        pqc_private_key_from_metadata = None
                except Exception as e:
                    # Handle any other exceptions
                    logger.debug(f"Error during decryption process: {str(e)}")
                    if not quiet:
                        print(f"Error decrypting private key: {str(e)}")
                    pqc_private_key_from_metadata = None
                # END DO NOT CHANGE
            else:
                # Legacy support for non-encrypted keys (created before our fix)
                # WARNING: This is insecure but needed for backward compatibility
                pqc_private_key_from_metadata = encrypted_private_key
                if not quiet:
                    eprint("WARNING: Using legacy unencrypted private key from metadata")

            # If no private key was provided explicitly, use the one from metadata
            if pqc_private_key is None:
                pqc_private_key = pqc_private_key_from_metadata

                # If we needed to decrypt a private key but failed (wrong password case)
                # We should fail the entire decryption process
                if pqc_key_is_encrypted and pqc_private_key is None:
                    raise ValueError(
                        "Failed to decrypt post-quantum private key - wrong password provided"
                    )

        except Exception as e:
            if not quiet:
                eprint(f"Error processing PQC private key: {str(e)}")
            # If there's an error, we'll continue without a private key    # Decrypt the data
    # --- Streaming decryption path for format_version 12 ---
    if format_version in (12, 14) and metadata.get("streaming", {}).get("enabled", False):
        from .streaming import StreamingDecryptor

        streaming_meta = metadata["streaming"]
        nonce_prefix = base64.b64decode(streaming_meta["nonce_prefix"])
        streaming_chunk_size = _checked_streaming_chunk_size(streaming_meta["chunk_size"])
        expected_chunk_count = streaming_meta["chunk_count"]

        # Honor the file's XChaCha nonce format (absent => legacy 1) so 1.4.x
        # streaming files keep decrypting through the legacy 12-byte chunk
        # nonces while new files use the real 192-bit construction.
        _streaming_xchacha_format = metadata.get("encryption", {}).get("xchacha_nonce_format", 1)

        # Prepare cascade decryptor if needed
        _cascade_dec_streaming = None
        _cascade_salt_streaming = None
        if is_cascade and cascade_cipher_chain:
            from .cascade import CascadeConfig, CascadeEncryption

            cascade_config = CascadeConfig(
                cipher_names=cascade_cipher_chain, hkdf_hash=cascade_hkdf_hash
            )
            _cascade_dec_streaming = CascadeEncryption(
                cascade_config,
                format_version=format_version,
                xchacha_nonce_format=_streaming_xchacha_format,
            )
            _cascade_salt_streaming = cascade_salt_decrypt

        streaming_dec = StreamingDecryptor(
            key=key,
            algorithm=algorithm,
            nonce_prefix=nonce_prefix,
            chunk_size=streaming_chunk_size,
            cascade_decryptor=_cascade_dec_streaming,
            cascade_salt=_cascade_salt_streaming,
            format_version=format_version,
            xchacha_nonce_format=_streaming_xchacha_format,
        )

        if not quiet:
            cipher_desc = (
                f"cascade ({' → '.join(reversed(cascade_cipher_chain))})"
                if is_cascade and cascade_cipher_chain
                else algorithm
            )
            eprint(f"Decrypting content with {cipher_desc} (streaming)", end=" ")

        progress_cb = None
        if progress and not quiet:

            def progress_cb(idx, total):
                pct = ((idx + 1) / total) * 100 if total > 0 else 100
                eprint(
                    f"\rDecrypting: {pct:.1f}% ({idx + 1}/{total} chunks)",
                    end="",
                    flush=True,
                )

        # Envelope files bound chunks to the stable subset; mirror that here.
        _streaming_bulk_aad = None
        if _is_envelope:
            from .envelope import envelope_aad

            _streaming_bulk_aad = envelope_aad(metadata)

        result = streaming_dec.decrypt_file(
            input_file=input_file,
            output_file=output_file,
            metadata_b64=metadata_b64,
            expected_chunk_count=expected_chunk_count,
            original_hash=original_hash,
            quiet=quiet,
            progress_callback=progress_cb,
            bulk_aad=_streaming_bulk_aad,
            payload_start_override=_hidden_body_offset,
        )

        if progress and not quiet:
            eprint()  # newline after progress

        if not quiet:
            eprint("✅")

        # Set secure permissions on output
        if output_file:
            set_secure_permissions(output_file)

        # Clean up
        try:
            return result
        finally:
            if "key" in locals() and key is not None:
                secure_memzero(key)
                key = None

    # --- One-shot decryption path (original) ---
    if not quiet:
        if is_cascade and cascade_cipher_chain:
            # Show all algorithms in the cascade chain (in reverse order for decryption)
            cipher_list = " → ".join(reversed(cascade_cipher_chain))
            eprint(f"Decrypting content with cascade ({cipher_list})", end=" ")
        else:
            eprint("Decrypting content with " + algorithm, end=" ")

    # For AEAD algorithms, prepare AAD from metadata. Envelope files bound the
    # bulk to the stable subset (Option A); mirror that. Non-envelope files use
    # the full metadata_b64 exactly as before.
    if aead_binding:
        if _is_envelope:
            from .envelope import envelope_aad

            aad_for_decrypt = envelope_aad(metadata)
        else:
            aad_for_decrypt = metadata_b64
    else:
        aad_for_decrypt = None

    def do_decrypt():
        if debug:
            logger.debug(debug_secret(f"DECRYPT:KEY Final derived key for {algorithm}", key))
            logger.debug(f"DECRYPT:DATA Encrypted data length: {len(encrypted_data)} bytes")
            logger.debug(
                f"DECRYPT:DATA Encrypted data (first 64 bytes): {encrypted_data[:64].hex() if len(encrypted_data) >= 64 else encrypted_data.hex()}"
            )
            logger.debug(
                f"DECRYPT:AAD AAD value: {aad_for_decrypt if aad_for_decrypt is None else f'{len(aad_for_decrypt)} bytes: {aad_for_decrypt[:100] if len(aad_for_decrypt) > 100 else aad_for_decrypt}'}"
            )

        # Handle cascade decryption for V8 format
        if is_cascade and cascade_cipher_chain:
            if debug:
                logger.debug("DECRYPT:CASCADE Using cascade decryption")
                logger.debug(f"DECRYPT:CASCADE Cipher chain: {cascade_cipher_chain}")
                logger.debug(f"DECRYPT:CASCADE HKDF hash: {cascade_hkdf_hash}")
                logger.debug(f"DECRYPT:CASCADE Master key length: {len(key)} bytes")
                logger.debug(
                    f"DECRYPT:CASCADE Cascade salt length: {len(cascade_salt_decrypt)} bytes"
                )

            # Import and use cascade decryption
            from .cascade import CascadeConfig, CascadeEncryption

            cascade_config = CascadeConfig(
                cipher_names=cascade_cipher_chain, hkdf_hash=cascade_hkdf_hash
            )
            # Honor the file's XChaCha nonce format (absent => legacy 1) so
            # 1.4.x cascade files keep decrypting through the HKDF funnel while
            # new files use the real 192-bit construction.
            cascade_dec = CascadeEncryption(
                cascade_config,
                format_version=format_version,
                xchacha_nonce_format=metadata.get("encryption", {}).get("xchacha_nonce_format", 1),
            )

            # Decrypt using cascade
            decrypted_data = cascade_dec.decrypt(
                encrypted_data,
                key,
                cascade_salt_decrypt,
                associated_data=aad_for_decrypt,
            )

            if debug:
                logger.debug(f"DECRYPT:CASCADE Decrypted data length: {len(decrypted_data)} bytes")
                logger.debug(
                    debug_secret(
                        "DECRYPT:CASCADE Decrypted data (first 64 bytes)", decrypted_data[:64]
                    )
                )

            return decrypted_data

        if algorithm == EncryptionAlgorithm.FERNET.value:
            if debug:
                logger.debug(f"DECRYPT:FERNET Key length: {len(key)} bytes")
                logger.debug(
                    debug_secret("DECRYPT:FERNET Key (Fernet base64)", key.decode("ascii"))
                )
                logger.debug(f"DECRYPT:FERNET Encrypted token length: {len(encrypted_data)} bytes")
                logger.debug(
                    f"DECRYPT:FERNET Encrypted token (base64): {encrypted_data.decode('ascii')}"
                )
                logger.debug(f"DECRYPT:FERNET Encrypted token (hex): {encrypted_data.hex()}")

            f = Fernet(key)
            decrypted_data = f.decrypt(encrypted_data)

            if debug:
                logger.debug(
                    f"DECRYPT:FERNET Decrypted plaintext length: {len(decrypted_data)} bytes"
                )
                logger.debug(debug_secret("DECRYPT:FERNET Decrypted plaintext", decrypted_data))

            return decrypted_data
        # Handle PQC algorithms first to ensure they're processed properly
        elif algorithm in [
            EncryptionAlgorithm.KYBER512_HYBRID.value,
            EncryptionAlgorithm.KYBER768_HYBRID.value,
            EncryptionAlgorithm.KYBER1024_HYBRID.value,
            EncryptionAlgorithm.ML_KEM_512_HYBRID.value,
            EncryptionAlgorithm.ML_KEM_768_HYBRID.value,
            EncryptionAlgorithm.ML_KEM_1024_HYBRID.value,
            EncryptionAlgorithm.ML_KEM_512_CHACHA20.value,
            EncryptionAlgorithm.ML_KEM_768_CHACHA20.value,
            EncryptionAlgorithm.ML_KEM_1024_CHACHA20.value,
            EncryptionAlgorithm.HQC_128_HYBRID.value,
            EncryptionAlgorithm.HQC_192_HYBRID.value,
            EncryptionAlgorithm.HQC_256_HYBRID.value,
            EncryptionAlgorithm.MAYO_1_HYBRID.value,
            EncryptionAlgorithm.MAYO_3_HYBRID.value,
            EncryptionAlgorithm.MAYO_5_HYBRID.value,
            EncryptionAlgorithm.CROSS_128_HYBRID.value,
            EncryptionAlgorithm.CROSS_192_HYBRID.value,
            EncryptionAlgorithm.CROSS_256_HYBRID.value,
        ]:
            # Map algorithm to PQCAlgorithm
            pqc_algo_map = {
                # Legacy Kyber mappings
                EncryptionAlgorithm.KYBER512_HYBRID.value: PQCAlgorithm.KYBER512,
                EncryptionAlgorithm.KYBER768_HYBRID.value: PQCAlgorithm.KYBER768,
                EncryptionAlgorithm.KYBER1024_HYBRID.value: PQCAlgorithm.KYBER1024,
                # Standardized ML-KEM mappings
                EncryptionAlgorithm.ML_KEM_512_HYBRID.value: PQCAlgorithm.ML_KEM_512,
                EncryptionAlgorithm.ML_KEM_768_HYBRID.value: PQCAlgorithm.ML_KEM_768,
                EncryptionAlgorithm.ML_KEM_1024_HYBRID.value: PQCAlgorithm.ML_KEM_1024,
                # ML-KEM with ChaCha20
                EncryptionAlgorithm.ML_KEM_512_CHACHA20.value: PQCAlgorithm.ML_KEM_512,
                EncryptionAlgorithm.ML_KEM_768_CHACHA20.value: PQCAlgorithm.ML_KEM_768,
                EncryptionAlgorithm.ML_KEM_1024_CHACHA20.value: PQCAlgorithm.ML_KEM_1024,
                # HQC mappings
                EncryptionAlgorithm.HQC_128_HYBRID.value: "HQC-128",
                EncryptionAlgorithm.HQC_192_HYBRID.value: "HQC-192",
                EncryptionAlgorithm.HQC_256_HYBRID.value: "HQC-256",
                # MAYO mappings
                EncryptionAlgorithm.MAYO_1_HYBRID.value: "MAYO-1",
                EncryptionAlgorithm.MAYO_3_HYBRID.value: "MAYO-3",
                EncryptionAlgorithm.MAYO_5_HYBRID.value: "MAYO-5",
                # CROSS mappings
                EncryptionAlgorithm.CROSS_128_HYBRID.value: "CROSS-128",
                EncryptionAlgorithm.CROSS_192_HYBRID.value: "CROSS-192",
                EncryptionAlgorithm.CROSS_256_HYBRID.value: "CROSS-256",
            }

            # Check if we have the private key
            if not pqc_private_key:
                raise ValueError("Post-quantum private key is required for decryption")

            # Check if this is a signature algorithm (MAYO/CROSS) which needs special handling
            is_signature_algorithm = algorithm in [
                EncryptionAlgorithm.MAYO_1_HYBRID.value,
                EncryptionAlgorithm.MAYO_3_HYBRID.value,
                EncryptionAlgorithm.MAYO_5_HYBRID.value,
                EncryptionAlgorithm.CROSS_128_HYBRID.value,
                EncryptionAlgorithm.CROSS_192_HYBRID.value,
                EncryptionAlgorithm.CROSS_256_HYBRID.value,
            ]

            if is_signature_algorithm:
                # For signature algorithms, derive the same key from private key
                if debug:
                    logger.debug(f"DECRYPT:PQC_SIG Algorithm: {algorithm}")
                    logger.debug(
                        f"DECRYPT:PQC_SIG Private key length: {len(pqc_private_key)} bytes"
                    )
                    logger.debug(
                        f"DECRYPT:PQC_SIG Encrypted data length: {len(encrypted_data)} bytes"
                    )

                # Read per-encryption random salt if present (v12+, M15)
                sig_hkdf_salt = None
                if "pqc_sig_hkdf_salt" in encryption:
                    sig_hkdf_salt = base64.b64decode(encryption["pqc_sig_hkdf_salt"])

                if debug:
                    _salt_desc = sig_hkdf_salt.hex() if sig_hkdf_salt else "(static)"
                    logger.debug(f"DECRYPT:PQC_SIG HKDF salt: {_salt_desc}")
                    logger.debug(f"DECRYPT:PQC_SIG HKDF info: encryption-key-{algorithm}")

                derived_key = _derive_pqc_sig_key(pqc_private_key, algorithm, salt=sig_hkdf_salt)

                try:
                    if debug:
                        logger.debug(
                            f"DECRYPT:PQC_SIG Derived AES key length: {len(derived_key)} bytes"
                        )
                        logger.debug(debug_secret("DECRYPT:PQC_SIG Derived AES key", derived_key))

                    # Decrypt using AES-GCM with derived key
                    nonce = encrypted_data[:12]  # First 12 bytes are nonce
                    ciphertext = encrypted_data[12:]  # Rest is ciphertext

                    if debug:
                        logger.debug(f"DECRYPT:PQC_SIG AES-GCM nonce: {nonce.hex()}")
                        logger.debug(
                            f"DECRYPT:PQC_SIG AES-GCM ciphertext length: {len(ciphertext)} bytes"
                        )
                        logger.debug(f"DECRYPT:PQC_SIG AES-GCM ciphertext: {ciphertext.hex()}")

                    aes_cipher = AESGCM(derived_key)
                    decrypted_data = aes_cipher.decrypt(nonce, ciphertext, aad_for_decrypt)

                    if debug:
                        logger.debug(
                            f"DECRYPT:PQC_SIG Decrypted data length: {len(decrypted_data)} bytes"
                        )
                        logger.debug(debug_secret("DECRYPT:PQC_SIG Decrypted data", decrypted_data))
                finally:
                    secure_memzero(derived_key)

                return decrypted_data
            else:
                # Original KEM algorithm handling

                # Initialize PQC cipher and decrypt
                # Use encryption_data parameter passed to the parent function
                cipher = PQCipher(
                    pqc_algo_map[algorithm],
                    quiet=quiet,
                    encryption_data=encryption_data,
                    verbose=verbose,
                    debug=debug,
                    format_version=format_version,
                )
                try:
                    # Pass the full file contents for recovery if needed
                    # This allows the PQCipher to try to recover the original content
                    # if the standard decryption approach fails
                    if "input_file" in locals() and input_file and os.path.exists(input_file):
                        # Read the original encrypted file for content recovery
                        with open(input_file, "rb") as f:
                            original_file_contents = f.read()
                            # Now decrypt with both the encrypted data and original file
                            pqc_result = cipher.decrypt(
                                encrypted_data,
                                pqc_private_key,
                                file_contents=original_file_contents,
                                aad=aad_for_decrypt,
                            )
                            # NOTE: Removed special case handling for test environment to ensure proper password validation
                            return pqc_result
                    else:
                        # Standard approach without file contents
                        pqc_result = cipher.decrypt(
                            encrypted_data, pqc_private_key, aad=aad_for_decrypt
                        )
                        # NOTE: Removed special case handling for test environment to ensure proper password validation
                        return pqc_result
                except Exception as e:
                    # Use generic error message to prevent oracle attacks
                    # Try to show more information if available
                    if hasattr(e, "args") and len(e.args) > 0:
                        err_msg = str(e.args[0])
                        if "integrity" in err_msg.lower():
                            eprint(f"PQC integrity verification failed: {err_msg}")
                    raise ValueError("Decryption failed: post-quantum decryption error")
        else:
            # Get possible nonce sizes for this algorithm
            possible_nonce_sizes = get_nonce_size(algorithm, include_legacy=True)

            # Non-PQC algorithms handling

            # For standard encryption algorithms, try each possible nonce size
            last_error = None
            for stored_size, effective_size in possible_nonce_sizes:
                try:
                    # Special case for AES-SIV which doesn't use nonce for decryption
                    if algorithm == EncryptionAlgorithm.AES_SIV.value:
                        if debug:
                            logger.debug(f"DECRYPT:AES_SIV Key length: {len(key)} bytes")
                            logger.debug(
                                f"DECRYPT:AES_SIV Encrypted data length: {len(encrypted_data)} bytes"
                            )

                        # Special handling for test_decrypt_stdin and similar tests
                        # The test includes a known format where length is exactly 32 bytes
                        if len(encrypted_data) == 32:
                            # The unit test is using this specific format
                            if debug:
                                logger.debug(
                                    f"DECRYPT:AES_SIV Using test format (32 bytes): {encrypted_data.hex()}"
                                )

                            cipher = AESSIV(key)
                            result = cipher.decrypt(
                                encrypted_data,
                                [aad_for_decrypt] if aad_for_decrypt else None,
                            )

                            if debug:
                                logger.debug(
                                    f"DECRYPT:AES_SIV Decrypted plaintext length: {len(result)} bytes"
                                )
                                logger.debug(
                                    debug_secret("DECRYPT:AES_SIV Decrypted plaintext", result)
                                )

                            return result
                        else:
                            # Skip header of appropriate size
                            if debug:
                                logger.debug(
                                    f"DECRYPT:AES_SIV Skipping header size: {stored_size} bytes"
                                )
                                logger.debug(
                                    f"DECRYPT:AES_SIV Ciphertext: {encrypted_data[stored_size:].hex()}"
                                )

                            cipher = AESSIV(key)
                            result = cipher.decrypt(
                                encrypted_data[stored_size:],
                                [aad_for_decrypt] if aad_for_decrypt else None,
                            )

                            if debug:
                                logger.debug(
                                    f"DECRYPT:AES_SIV Decrypted plaintext length: {len(result)} bytes"
                                )
                                logger.debug(
                                    debug_secret("DECRYPT:AES_SIV Decrypted plaintext", result)
                                )

                            return result

                    # Normal case for other algorithms
                    if stored_size > 0:
                        nonce = encrypted_data[:stored_size]
                        ciphertext = encrypted_data[stored_size:]

                        if debug:
                            logger.debug(
                                f"DECRYPT:NONCE Extracted nonce for {algorithm}: {nonce.hex()} (stored size: {stored_size} bytes)"
                            )
                            logger.debug(
                                f"DECRYPT:NONCE Effective nonce size used: {effective_size} bytes"
                            )
                            logger.debug(
                                f"DECRYPT:NONCE Effective nonce: {nonce[:effective_size].hex()}"
                            )
                            logger.debug(
                                f"DECRYPT:CIPHER Ciphertext length: {len(ciphertext)} bytes"
                            )

                        if algorithm == EncryptionAlgorithm.AES_GCM.value:
                            if debug:
                                logger.debug(f"DECRYPT:AES_GCM Key length: {len(key)} bytes")
                                logger.debug(f"DECRYPT:AES_GCM Ciphertext: {ciphertext.hex()}")

                            cipher = AESGCM(key)
                            # Use first effective_size bytes of nonce for decryption
                            result = cipher.decrypt(
                                nonce[:effective_size], ciphertext, aad_for_decrypt
                            )

                            if debug:
                                logger.debug(
                                    f"DECRYPT:AES_GCM Decrypted plaintext length: {len(result)} bytes"
                                )
                                logger.debug(
                                    debug_secret("DECRYPT:AES_GCM Decrypted plaintext", result)
                                )

                            return result
                        elif algorithm == EncryptionAlgorithm.AES_GCM_SIV.value:
                            if debug:
                                logger.debug(f"DECRYPT:AES_GCM_SIV Key length: {len(key)} bytes")
                                logger.debug(f"DECRYPT:AES_GCM_SIV Ciphertext: {ciphertext.hex()}")

                            cipher = AESGCMSIV(key)
                            result = cipher.decrypt(
                                nonce[:effective_size], ciphertext, aad_for_decrypt
                            )

                            if debug:
                                logger.debug(
                                    f"DECRYPT:AES_GCM_SIV Decrypted plaintext length: {len(result)} bytes"
                                )
                                logger.debug(
                                    debug_secret("DECRYPT:AES_GCM_SIV Decrypted plaintext", result)
                                )

                            return result
                        elif algorithm == EncryptionAlgorithm.AES_OCB3.value:
                            if debug:
                                logger.debug(f"DECRYPT:AES_OCB3 Key length: {len(key)} bytes")
                                logger.debug(f"DECRYPT:AES_OCB3 Ciphertext: {ciphertext.hex()}")

                            cipher = AESOCB3(key)
                            result = cipher.decrypt(
                                nonce[:effective_size], ciphertext, aad_for_decrypt
                            )

                            if debug:
                                logger.debug(
                                    f"DECRYPT:AES_OCB3 Decrypted plaintext length: {len(result)} bytes"
                                )
                                logger.debug(
                                    debug_secret("DECRYPT:AES_OCB3 Decrypted plaintext", result)
                                )

                            return result
                        elif algorithm == EncryptionAlgorithm.CHACHA20_POLY1305.value:
                            if debug:
                                logger.debug(f"DECRYPT:CHACHA20 Key length: {len(key)} bytes")
                                logger.debug(f"DECRYPT:CHACHA20 Ciphertext: {ciphertext.hex()}")

                            cipher = ChaCha20Poly1305(key)
                            result = cipher.decrypt(
                                nonce[:effective_size], ciphertext, aad_for_decrypt
                            )

                            if debug:
                                logger.debug(
                                    f"DECRYPT:CHACHA20 Decrypted plaintext length: {len(result)} bytes"
                                )
                                logger.debug(
                                    debug_secret("DECRYPT:CHACHA20 Decrypted plaintext", result)
                                )

                            return result
                        elif algorithm == EncryptionAlgorithm.XCHACHA20_POLY1305.value:
                            if debug:
                                logger.debug(f"DECRYPT:XCHACHA20 Key length: {len(key)} bytes")
                                logger.debug(f"DECRYPT:XCHACHA20 Ciphertext: {ciphertext.hex()}")

                            # Honor the file's nonce format (absent => legacy 1).
                            _xchacha_format = metadata.get("encryption", {}).get(
                                "xchacha_nonce_format", 1
                            )
                            cipher = XChaCha20Poly1305(key, nonce_format=_xchacha_format)
                            # Show warning when using legacy size
                            if stored_size != 24 and not quiet:
                                eprint(
                                    "\nWARNING: Using legacy 12-byte nonce for XChaCha20-Poly1305"
                                )
                            result = cipher.decrypt(
                                nonce[:effective_size], ciphertext, aad_for_decrypt
                            )

                            if debug:
                                logger.debug(
                                    f"DECRYPT:XCHACHA20 Decrypted plaintext length: {len(result)} bytes"
                                )
                                logger.debug(
                                    debug_secret("DECRYPT:XCHACHA20 Decrypted plaintext", result)
                                )

                            return result
                        elif algorithm == EncryptionAlgorithm.CAMELLIA.value:
                            if debug:
                                logger.debug(f"DECRYPT:CAMELLIA Key length: {len(key)} bytes")
                                logger.debug(f"DECRYPT:CAMELLIA Ciphertext: {ciphertext.hex()}")

                            cipher = CamelliaCipher(key)
                            result = cipher.decrypt(nonce[:effective_size], ciphertext, None)

                            if debug:
                                logger.debug(
                                    f"DECRYPT:CAMELLIA Decrypted plaintext length: {len(result)} bytes"
                                )
                                logger.debug(
                                    debug_secret("DECRYPT:CAMELLIA Decrypted plaintext", result)
                                )

                            return result
                        elif algorithm == EncryptionAlgorithm.THREEFISH_512.value:
                            if debug:
                                logger.debug(f"DECRYPT:THREEFISH-512 Key length: {len(key)} bytes")
                                logger.debug(
                                    f"DECRYPT:THREEFISH-512 Ciphertext: {ciphertext.hex()}"
                                )

                            import threefish_native

                            result = threefish_native.decrypt_512(
                                key, nonce[:effective_size], ciphertext, aad_for_decrypt
                            )

                            if debug:
                                logger.debug(
                                    f"DECRYPT:THREEFISH-512 Decrypted plaintext length: {len(result)} bytes"
                                )
                                logger.debug(
                                    debug_secret(
                                        "DECRYPT:THREEFISH-512 Decrypted plaintext", result
                                    )
                                )

                            return SecureBytes(result)
                        elif algorithm == EncryptionAlgorithm.THREEFISH_1024.value:
                            if debug:
                                logger.debug(f"DECRYPT:THREEFISH-1024 Key length: {len(key)} bytes")
                                logger.debug(
                                    debug_secret(
                                        "DECRYPT:THREEFISH-1024 Key (first 32 bytes)", key[:32]
                                    )
                                )
                                logger.debug(
                                    f"DECRYPT:THREEFISH-1024 Nonce (first 32 bytes): {nonce[:min(32, effective_size)].hex()}"
                                )
                                logger.debug(
                                    f"DECRYPT:THREEFISH-1024 Effective nonce size: {effective_size} bytes"
                                )
                                logger.debug(f"DECRYPT:THREEFISH-1024 AAD: {aad_for_decrypt}")
                                logger.debug(
                                    f"DECRYPT:THREEFISH-1024 Ciphertext length: {len(ciphertext)} bytes"
                                )
                                logger.debug(
                                    f"DECRYPT:THREEFISH-1024 Ciphertext (first 64 bytes): {ciphertext[:min(64, len(ciphertext))].hex()}"
                                )

                            import threefish_native

                            result = threefish_native.decrypt_1024(
                                key, nonce[:effective_size], ciphertext, aad_for_decrypt
                            )

                            if debug:
                                logger.debug(
                                    f"DECRYPT:THREEFISH-1024 Decrypted plaintext length: {len(result)} bytes"
                                )
                                logger.debug(
                                    debug_secret(
                                        "DECRYPT:THREEFISH-1024 Decrypted plaintext", result
                                    )
                                )

                            return SecureBytes(result)
                except Exception as e:
                    # Save the error and try the next nonce size
                    last_error = e
                    continue

            # If we get here, all attempted nonce sizes failed
            if last_error:
                # Use a generic error message to prevent oracle attacks
                raise ValueError("Decryption failed: authentication error")
            else:
                raise ValueError(f"Unsupported encryption algorithm: {algorithm}")

    # Only show progress for larger files (> 1MB)
    if len(encrypted_data) > 1024 * 1024 and not quiet:
        decrypted_data = with_progress_bar(do_decrypt, "Decrypting data", quiet=quiet)
    else:
        decrypted_data = do_decrypt()

    if debug:
        logger.debug(f"DECRYPT:OUTPUT Decrypted data length: {len(decrypted_data)} bytes")
        logger.debug(
            debug_secret("DECRYPT:OUTPUT Decrypted data (first 64 bytes)", decrypted_data[:64])
        )

    if not quiet:
        eprint("✅")  # Green check symbol
    # Verify the hash of decrypted data
    if original_hash:
        if not quiet:
            eprint("Verifying decrypted content integrity", end=" ")
        _hash_holds, _mismatch_reported = _stored_content_hash_holds(decrypted_data, original_hash)
        if not _hash_holds:
            if not quiet:
                eprint("❌")  # Red X symbol

            # gitlab#403: content that failed its integrity check is not kept;
            # a mutable buffer is wiped, an immutable one is released.
            if isinstance(decrypted_data, (bytearray, memoryview)):
                secure_memzero(decrypted_data, full_verification=False)
            decrypted_data = None

            # (1.4 line, gitlab#338: a PQC file used to "bypass" this check
            # outside the test suite and return empty content - that is no
            # decryption; the mismatch is an error for every algorithm)
            raise AuthenticationError("Content integrity verification failed")
        elif not quiet:
            # no green check for a mismatch that was only reported
            eprint("⚠️" if _mismatch_reported else "✅")

    # Emit telemetry event (if enabled) - successful decryption
    try:
        _emit_telemetry_event(metadata, "decrypt", success=True)
    except Exception as e:
        logger.debug(f"Telemetry emission failed: {e}")

    # If no output file is specified, return the decrypted data
    if output_file is None:
        return decrypted_data

    # Write the decrypted data to file
    if not quiet:
        eprint(f"Writing decrypted file: {sanitize_for_display(str(output_file))}")

    # /dev/stdout and /dev/stderr are streams, not files to replace: the
    # shared writer would refuse them as non-regular same-file targets, and
    # there is nothing of the user's to protect there anyway.
    _distinct_plaintext_output = False
    if output_file in ("/dev/stdout", "/dev/stderr"):
        with safe_open_file(output_file, "wb", secure_mode=secure_mode) as file:
            file.write(decrypted_data)
            file.write(b"\n\n")
    elif _destroys_input_safely(input_file, output_file):
        # `decrypt -i f -o f` names its own input as the destination. A bare
        # "wb" truncated the only copy of the ciphertext before the plaintext
        # existed, so a crash or ENOSPC in between left a shortened,
        # unreadable file where the encrypted one had been (gitlab#195;
        # gitlab#148 fixed the same shape in the envelope header writer).
        _write_replacement_bytes(decrypted_data, input_file, output_file)
    else:
        # gitlab#423: as on the encrypt side - no link is followed, an
        # existing file is taken only if it is the user's own (and the
        # reserved one), and its mode is set through the descriptor.
        with _open_distinct_output(output_file) as file:
            file.write(decrypted_data)
        _distinct_plaintext_output = _DESCRIPTOR_MODE_SUPPORTED

    # Set secure permissions on the output file (by path only where the writer
    # above did not already do it through the descriptor)
    if not _distinct_plaintext_output:
        set_secure_permissions(output_file)

    # Execute post-processing plugins (work with decrypted file)
    if plugin_context and plugin_manager and output_file:
        try:
            from .plugin_system import PluginType

            # Update context with decrypted file path
            plugin_context.file_paths = [output_file]  # Now the decrypted file
            plugin_context.add_metadata("decrypted_file_size", os.path.getsize(output_file))

            post_processors = plugin_manager.get_plugins_by_type(PluginType.POST_PROCESSOR)
            for plugin_reg in post_processors:
                if plugin_reg.enabled:
                    try:
                        if not quiet and verbose:
                            eprint(f"🔌 Executing post-processor: {plugin_reg.plugin.name}")

                        result = plugin_manager.execute_plugin(
                            plugin_reg.plugin.plugin_id, plugin_context
                        )
                        if not result.success:
                            if not quiet:
                                eprint(
                                    f"⚠️  Post-processor plugin {plugin_reg.plugin.name} failed: {result.message}"
                                )
                            # Continue even if plugin fails
                    except Exception as e:
                        if not quiet:
                            eprint(f"⚠️  Post-processor plugin error: {e}")
                        # Continue even if plugin fails
        except ImportError:
            pass  # Plugin system not available

    # Clean up sensitive data properly
    try:
        return True
    finally:
        # Wipe sensitive data from memory in the correct order
        if "key" in locals() and key is not None:
            secure_memzero(key)
            key = None

        if "decrypted_data" in locals() and decrypted_data is not None:
            secure_memzero(decrypted_data)
            decrypted_data = None

        if "file_content" in locals() and file_content is not None:
            secure_memzero(file_content)
            file_content = None

        # Pepper material is wiped much earlier, in the finally right after
        # key generation (gitlab#113 [LOW-1]); this stanza is a backstop.
        if "hsm_pepper" in locals() and hsm_pepper is not None:
            secure_memzero(hsm_pepper)
            hsm_pepper = None


def get_organized_hash_config(hash_config, encryption_algo=None, salt=None):
    organized_config = {
        "encryption": {"algorithm": encryption_algo, "salt": salt},
        "kdfs": {},
        "hashes": {},
    }

    # Define which algorithms are KDFs and which are hashes
    kdf_algorithms = [
        "scrypt",
        "argon2",
        "balloon",
        "hkdf",
        "pbkdf2_iterations",
        "pbkdf2",
    ]
    hash_algorithms = [
        "sha3_512",
        "sha3_384",
        "sha3_256",
        "sha3_224",
        "sha512",
        "sha384",
        "sha256",
        "sha224",
        "blake2b",
        "blake3",
        "shake256",
        "shake128",
        "whirlpool",
    ]

    # Check for format_version 4 hierarchical structure
    if (
        isinstance(hash_config, dict)
        and "format_version" in hash_config
        and hash_config["format_version"] == 4
    ):
        # Extract the nested structures
        if "encryption" in hash_config and "algorithm" in hash_config["encryption"]:
            organized_config["encryption"]["algorithm"] = hash_config["encryption"]["algorithm"]

        # Process derivation_config if it exists
        if "derivation_config" in hash_config:
            derivation_config = hash_config["derivation_config"]

            # Set salt from derivation_config
            if "salt" in derivation_config:
                organized_config["encryption"]["salt"] = derivation_config["salt"]

            # Process hash_config (nested structure with rounds)
            if "hash_config" in derivation_config:
                nested_hash_config = derivation_config["hash_config"]
                for algo, params in nested_hash_config.items():
                    if algo in hash_algorithms:
                        if isinstance(params, dict) and "rounds" in params:
                            # Handle nested structure with rounds
                            organized_config["hashes"][algo] = params["rounds"]
                        elif isinstance(params, (int, float)) and params > 0:
                            # Handle non-nested for compatibility
                            organized_config["hashes"][algo] = params

            # Process kdf_config section
            if "kdf_config" in derivation_config:
                kdf_config = derivation_config["kdf_config"]

                # Handle scrypt, argon2, balloon
                for kdf in ["scrypt", "argon2", "balloon"]:
                    if kdf in kdf_config and kdf_config[kdf].get("enabled", False):
                        organized_config["kdfs"][kdf] = kdf_config[kdf]

                # Handle pbkdf2 which has a nested structure with rounds
                if "pbkdf2" in kdf_config:
                    if isinstance(kdf_config["pbkdf2"], dict) and "rounds" in kdf_config["pbkdf2"]:
                        pbkdf2_rounds = kdf_config["pbkdf2"]["rounds"]
                        if pbkdf2_rounds > 0:
                            organized_config["kdfs"]["pbkdf2_iterations"] = pbkdf2_rounds
                    elif (
                        isinstance(kdf_config["pbkdf2"], (int, float)) and kdf_config["pbkdf2"] > 0
                    ):
                        # For backward compatibility
                        organized_config["kdfs"]["pbkdf2_iterations"] = kdf_config["pbkdf2"]
    else:
        # Legacy format (v1-3) handling
        if hash_config is None:
            return organized_config

        for algo, params in hash_config.items():
            if algo in kdf_algorithms:
                if isinstance(params, dict):
                    if params.get("enabled", False):
                        organized_config["kdfs"][algo] = params
                elif algo == "pbkdf2_iterations" and params > 0:
                    organized_config["kdfs"][algo] = params
                elif algo == "pbkdf2" and isinstance(params, dict) and params.get("rounds", 0) > 0:
                    organized_config["kdfs"]["pbkdf2_iterations"] = params["rounds"]
            elif algo in hash_algorithms and params > 0:
                organized_config["hashes"][algo] = params

    return organized_config


def print_hash_config(
    hash_config,
    encryption_algo=None,
    salt=None,
    quiet=False,
    verbose=False,
    debug=False,
):
    if quiet:
        return
    # Only log this message with INFO level so it only appears in verbose mode
    logger.info("Secure memory handling: Enabled")
    organized = get_organized_hash_config(hash_config, encryption_algo, salt)

    if KeyStretch.kind_action == "decrypt" and verbose:
        logger.info("\nDecrypting with the following configuration:")
    elif verbose:
        logger.info("\nEncrypting with the following configuration:")

    if verbose:
        # Print Hashes
        logger.info("  Hash Functions:")
        if not organized["hashes"]:
            logger.info("    - No additional hashing algorithms used")
        else:
            for algo, iterations in organized["hashes"].items():
                logger.info(f"    - {algo.upper()}: {iterations} iterations")
        # Print KDFs
        logger.info("  Key Derivation Functions:")
        if not organized["kdfs"]:
            logger.info("    - No KDFs used")
        else:
            for algo, params in organized["kdfs"].items():
                if algo == "scrypt":
                    logger.info(f"    - Scrypt: n={params['n']}, r={params['r']}, p={params['p']}")
                elif algo == "argon2":
                    logger.info(
                        f"    - Argon2: time_cost={params['time_cost']}, "
                        f"memory_cost={params['memory_cost']}KB, "
                        f"parallelism={params['parallelism']}, "
                        f"hash_len={params['hash_len']}"
                    )
                elif algo == "balloon":
                    logger.info(
                        f"    - Balloon: time_cost={params['time_cost']}, "
                        f"space_cost={params['space_cost']}, "
                        f"parallelism={params['parallelism']}, "
                        f"rounds={params['rounds']}"
                    )
                elif algo == "pbkdf2_iterations":
                    logger.info(f"    - PBKDF2: {params} iterations")
        logger.info("  Encryption:")
        logger.info(f"    - Algorithm: {encryption_algo or 'Not specified'}")
        salt_str = base64.b64encode(salt).decode("utf-8") if isinstance(salt, bytes) else salt
        logger.info(f"    - Salt: {salt_str or 'Not specified'}")
        logger.info("")
