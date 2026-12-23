# \!/usr/bin/env python3
"""
Secure Error Handling Module

This module provides standardized error handling for cryptographic operations,
ensuring consistent behavior and preventing information leakage through error
channels.
"""

import functools
import inspect
import os
import random
import secrets
import threading
import time
import traceback
from enum import Enum, auto


class ErrorCategory(Enum):
    """Enumeration of error categories for standardized error handling."""

    VALIDATION = auto()  # Input validation errors
    ENCRYPTION = auto()  # Encryption operation errors
    DECRYPTION = auto()  # Decryption operation errors
    AUTHENTICATION = auto()  # Authentication/integrity errors
    KEY_DERIVATION = auto()  # Key derivation errors
    MEMORY = auto()  # Memory handling errors
    INTERNAL = auto()  # Internal/unexpected errors
    PLATFORM = auto()  # Platform-specific errors
    PERMISSION = auto()  # Permission/access errors
    CONFIGURATION = auto()  # Configuration errors
    KEYSTORE = auto()  # Keystore operations errors


# Standard error messages by category - no sensitive details included
# These messages are carefully designed to provide consistent error
# patterns that don't leak information while still being useful
STANDARD_ERROR_MESSAGES = {
    # Generic format: "Security {operation} {result_status}"
    # This provides uniform format while still indicating the general category
    ErrorCategory.VALIDATION: "Security validation check failed",
    ErrorCategory.ENCRYPTION: "Security encryption operation failed",
    ErrorCategory.DECRYPTION: "Security decryption operation failed",
    ErrorCategory.AUTHENTICATION: "Security verification check failed",
    ErrorCategory.KEY_DERIVATION: "Security key derivation failed",
    ErrorCategory.MEMORY: "Security memory operation failed",
    ErrorCategory.INTERNAL: "Security internal operation failed",
    ErrorCategory.PLATFORM: "Security system compatibility check failed",
    ErrorCategory.PERMISSION: "Security permission check failed",
    ErrorCategory.CONFIGURATION: "Security configuration validation failed",
    ErrorCategory.KEYSTORE: "Security keystore operation failed",
}


# Extended error messages for test/development environments only
# These include more details for debugging while maintaining a consistent format
DEBUG_ERROR_MESSAGES = {
    # Format: "{standard_message} - Debug info: {details}"
    # This ensures test/dev environments still get useful information
    ErrorCategory.VALIDATION: "Security validation check failed - Debug info: {details}",
    ErrorCategory.ENCRYPTION: "Security encryption operation failed - Debug info: {details}",
    ErrorCategory.DECRYPTION: "Security decryption operation failed - Debug info: {details}",
    ErrorCategory.AUTHENTICATION: "Security verification check failed - Debug info: {details}",
    ErrorCategory.KEY_DERIVATION: "Security key derivation failed - Debug info: {details}",
    ErrorCategory.MEMORY: "Security memory operation failed - Debug info: {details}",
    ErrorCategory.INTERNAL: "Security internal operation failed - Debug info: {details}",
    ErrorCategory.PLATFORM: "Security system compatibility check failed - Debug info: {details}",
    ErrorCategory.PERMISSION: "Security permission check failed - Debug info: {details}",
    ErrorCategory.CONFIGURATION: "Security configuration validation failed - Debug info: {details}",
    ErrorCategory.KEYSTORE: "Security keystore operation failed - Debug info: {details}",
}


# Thread-local storage for jitter state with mutex protection
_jitter_state = threading.local()
_jitter_mutex = threading.RLock()  # Reentrant lock for thread safety

# Thread-local storage for debug mode state
_debug_state = threading.local()
_debug_mutex = threading.RLock()


# Initialize the thread-local state on import
def _init_thread_local_state():
    """Initialize thread-local state if not already done."""
    if not hasattr(_jitter_state, "initialized"):
        _jitter_state.last_jitter_time = 0
        _jitter_state.jitter_count = 0
        _jitter_state.total_jitter = 0
        _jitter_state.max_successive_calls = 0
        _jitter_state.initialized = True
    # Ensure all required attributes exist even if initialized flag is set
    if not hasattr(_jitter_state, "last_jitter_time"):
        _jitter_state.last_jitter_time = 0
    if not hasattr(_jitter_state, "jitter_count"):
        _jitter_state.jitter_count = 0
    if not hasattr(_jitter_state, "total_jitter"):
        _jitter_state.total_jitter = 0
    if not hasattr(_jitter_state, "max_successive_calls"):
        _jitter_state.max_successive_calls = 0


def _init_debug_state():
    """Initialize thread-local debug state if not already done."""
    if not hasattr(_debug_state, "initialized"):
        _debug_state.debug_mode = None  # None means "not explicitly set"
        _debug_state.initialized = True


# Detailed error text without raw-exception passthrough. Off unless a caller
# switches it on by calling set_error_details(): the test suite does (its
# assertions read the details), a program embedding this module may. Never
# from the environment - the PYTEST_CURRENT_TEST switch this replaces made
# any process with that variable set behave differently (gitlab#338).
_error_details = [False]


def set_error_details(enabled) -> None:
    """Include the detail text in SecureError messages (process-wide).

    Unlike ``set_debug_mode`` this does not make exceptions pass through
    unwrapped; it only decides whether the message carries the details.

    Args:
        enabled (bool): Whether messages carry their details.
    """
    _error_details[0] = bool(enabled)


def error_details_enabled() -> bool:
    """True when messages carry their details (``set_error_details`` or debug mode)."""
    return bool(_error_details[0]) or get_debug_mode()


def set_debug_mode(enabled):
    """
    Enable or disable debug mode for raw exception passthrough.

    When debug mode is enabled, exceptions will pass through unmodified
    instead of being wrapped in SecureError subclasses.

    Args:
        enabled (bool): Whether to enable debug mode

    Thread-safe: Uses thread-local storage to ensure debug mode
    only affects the current thread.
    """
    with _debug_mutex:
        _init_debug_state()
        _debug_state.debug_mode = bool(enabled)


def reset_debug_mode():
    """Forget an explicit set_debug_mode() call (back to the default, off).

    Thread-local like set_debug_mode(); intended for tests and for callers
    that enable debug mode for one operation only.
    """
    with _debug_mutex:
        _init_debug_state()
        _debug_state.debug_mode = None


def get_debug_mode():
    """
    Get current debug mode state.

    Returns:
        bool: True if debug mode is enabled, False otherwise

    Debug mode is ON only after an explicit set_debug_mode(True) in this
    thread -- the CLI does that for ``--debug``. gitlab#343: the former
    fallback to a ``DEBUG=1`` environment variable is gone; a variable
    exported for some unrelated tool must not switch this one to detailed
    error text and raw-exception passthrough.
    """
    with _debug_mutex:
        _init_debug_state()
        if _debug_state.debug_mode is not None:
            return _debug_state.debug_mode
    return False


def is_debug_passthrough_enabled():
    """
    Check if debug mode should pass through raw exceptions.

    Returns:
        bool: True if raw exceptions should pass through
    """
    return get_debug_mode()


def add_timing_jitter(min_ms=1, max_ms=20):
    """
    Add random timing jitter to prevent timing analysis of operations.

    This function uses thread-local storage to keep track of recent jitter
    values and avoids adding excessive jitter when called multiple times
    in quick succession. It's also thread-safe and reentrant.

    Args:
        min_ms (int): Minimum jitter in milliseconds (default: 1)
        max_ms (int): Maximum jitter in milliseconds (default: 20)

    Returns:
        float: The actual jitter time applied in milliseconds
    """
    # Bound inputs to reasonable values for security
    min_ms = max(0, min(min_ms, 100))  # Between 0 and 100ms
    max_ms = max(min_ms, min(max_ms, 500))  # Between min_ms and 500ms

    # Acquire thread-safety lock
    with _jitter_mutex:
        # Initialize thread-local state if needed
        _init_thread_local_state()

        # Get current high-precision time
        current_time = time.time()

        # Check if we've added jitter recently (within 10ms)
        time_since_last = current_time - _jitter_state.last_jitter_time

        # Determine jitter amount based on call frequency
        if time_since_last < 0.01:  # 10ms
            # If called multiple times in quick succession, adapt jitter
            _jitter_state.jitter_count += 1
            _jitter_state.max_successive_calls = max(
                _jitter_state.max_successive_calls, _jitter_state.jitter_count
            )

            if _jitter_state.jitter_count > 5:
                # After many quick calls, use minimal fixed jitter to preserve performance
                # But never drop below minimum
                jitter_ms = min_ms
            elif _jitter_state.jitter_count > 3:
                # For several quick calls, use minimal jitter but add some variance
                jitter_ms = min_ms + secrets.randbelow(2)
            else:
                # For first few quick calls, use a reduced range
                # This maintains security while preventing excessive slowdowns
                reduced_max = max(min_ms + 2, max_ms // _jitter_state.jitter_count)
                jitter_ms = min_ms + secrets.randbelow(reduced_max - min_ms)
        else:
            # Normal jitter for isolated calls
            _jitter_state.jitter_count = 1

            # Use high-entropy randomness for better security
            jitter_range = max_ms - min_ms
            if jitter_range > 0:
                jitter_ms = min_ms + secrets.randbelow(jitter_range + 1)
            else:
                jitter_ms = min_ms

        # Store the current time and update statistics
        _jitter_state.last_jitter_time = current_time
        _jitter_state.total_jitter += jitter_ms

    # Release the lock before sleeping to prevent blocking other threads
    # Apply the jitter - sleep is outside the lock to prevent blocking
    time.sleep(jitter_ms / 1000.0)

    return jitter_ms


def get_jitter_stats():
    """
    Get statistics about timing jitter usage.

    This function is useful for debugging and testing the jitter mechanism.
    It provides information about jitter behavior across thread calls.

    Returns:
        dict: Statistics about timing jitter usage
    """
    # Initialize if needed
    _init_thread_local_state()

    # Thread-safe access to statistics
    with _jitter_mutex:
        return {
            "total_jitter_ms": _jitter_state.total_jitter,
            "max_successive_calls": _jitter_state.max_successive_calls,
            "current_jitter_count": _jitter_state.jitter_count,
        }


class SecureError(Exception):
    """
    Base exception for all secure cryptographic operations.

    This exception class is designed to provide standardized
    error messages that don't leak sensitive information.
    """

    def __init__(self, category, details=None, original_exception=None):
        """
        Initialize a secure exception with standardized messaging.

        Args:
            category (ErrorCategory): The category of error
            details (str, optional): Additional details (only shown in debug mode)
            original_exception (Exception, optional): The original exception that was caught
        """
        self.category = category
        self.details = details
        self.original_exception = original_exception

        # Detailed text only with an explicit --debug (set_debug_mode) or an
        # explicit set_error_details(True); never from an environment
        # variable (gitlab#343; the PYTEST_CURRENT_TEST switch is gone,
        # gitlab#338 - the test suite calls set_error_details).
        self.debug_mode = error_details_enabled() or bool(
            getattr(type(self), "ALWAYS_DETAILED", False)
        )

        # Build the error message based on environment
        if self.debug_mode and details and getattr(type(self), "PLAIN_DETAILS", False):
            # gitlab#403: a refusal the user has to act on is its own text
            message = str(details)
        elif self.debug_mode and details:
            message = DEBUG_ERROR_MESSAGES[category].format(details=details)
        else:
            message = STANDARD_ERROR_MESSAGES[category]

        # Add timing jitter to prevent timing analysis
        self._add_timing_jitter()

        super().__init__(message)

    def _add_timing_jitter(self):
        """Add random timing jitter to prevent timing analysis of errors."""
        # Use the optimized timing jitter function
        add_timing_jitter(1, 20)


# Specialized exception classes for different operation types
class ValidationError(SecureError):
    """Exception for input validation failures."""

    def __init__(self, details=None, original_exception=None):
        super().__init__(ErrorCategory.VALIDATION, details, original_exception)


class EncryptionError(SecureError):
    """Exception for encryption operation failures."""

    def __init__(self, details=None, original_exception=None):
        super().__init__(ErrorCategory.ENCRYPTION, details, original_exception)


class DecryptionError(SecureError):
    """Exception for decryption operation failures."""

    def __init__(self, details=None, original_exception=None):
        super().__init__(ErrorCategory.DECRYPTION, details, original_exception)


class RekeyError(SecureError):
    """Exception for rekey operation failures."""

    def __init__(self, details=None, original_exception=None):
        super().__init__(ErrorCategory.ENCRYPTION, details, original_exception)


class RekeyRefusal(RekeyError):
    """A rekey refused on the request alone, before the old password is tried.

    gitlab#403: the reason (a target no reader accepts, a stage that is never
    run) is a fact about the request, so it is the message - without
    --debug and under --quiet.
    """

    ALWAYS_DETAILED = True
    PLAIN_DETAILS = True


def is_refusal(error: BaseException) -> bool:
    """Whether error is a refusal whose text is the reason the user must act on.

    Args:
        error: Any exception.

    Returns:
        True for the refusal classes (their message carries no secret-dependent
        information and is shown even under --quiet).
    """
    return bool(getattr(type(error), "PLAIN_DETAILS", False))


class AuthenticationError(SecureError):
    """Exception for authentication/integrity failures."""

    def __init__(self, details=None, original_exception=None):
        super().__init__(ErrorCategory.AUTHENTICATION, details, original_exception)


class KeyDerivationError(SecureError):
    """Exception for key derivation failures."""

    def __init__(self, details=None, original_exception=None):
        super().__init__(ErrorCategory.KEY_DERIVATION, details, original_exception)


class UserFacingRefusal(ValueError):
    """A request that is refused for a reason the user has to act on.

    gitlab#403. Raised for facts about the REQUEST (an option that no reader
    would honour, a stage that is never run) - never for anything that
    depends on a password or on key material. The error handlers turn it into
    :class:`RefusalError`, whose text is shown without ``--debug``; a plain
    ``ValueError`` keeps ending as the generic validation message.
    """


class RefusalError(ValidationError):
    """A refused request; the reason is always part of the message."""

    ALWAYS_DETAILED = True
    PLAIN_DETAILS = True


class KeyDerivationRefusal(KeyDerivationError):
    """A key derivation that is refused before any secret is tested.

    Used for conditions of the environment or of data received from a server
    (a missing library, a downgraded pepper blob) - facts that are the same
    for every password, so showing them is no oracle (gitlab#403).
    """

    ALWAYS_DETAILED = True
    PLAIN_DETAILS = True


class DecryptionRefusal(DecryptionError):
    """A decryption refused on the header alone, before any key is derived."""

    ALWAYS_DETAILED = True
    PLAIN_DETAILS = True


class MemoryError(SecureError):
    """Exception for secure memory operation failures."""

    def __init__(self, details=None, original_exception=None):
        super().__init__(ErrorCategory.MEMORY, details, original_exception)


class InternalError(SecureError):
    """Exception for internal/unexpected errors."""

    def __init__(self, details=None, original_exception=None):
        super().__init__(ErrorCategory.INTERNAL, details, original_exception)


class PlatformError(SecureError):
    """Exception for platform-specific operation failures."""

    def __init__(self, details=None, original_exception=None):
        super().__init__(ErrorCategory.PLATFORM, details, original_exception)


class PermissionError(SecureError):
    """Exception for permission/access failures."""

    def __init__(self, details=None, original_exception=None):
        super().__init__(ErrorCategory.PERMISSION, details, original_exception)


class ConfigurationError(SecureError):
    """Exception for configuration errors."""

    def __init__(self, details=None, original_exception=None):
        super().__init__(ErrorCategory.CONFIGURATION, details, original_exception)


def secure_error_handler(func=None, error_category=None):
    """
    Decorator to standardize error handling for cryptographic functions.

    This decorator:
    1. Adds timing jitter to prevent timing side channels
    2. Captures and translates exceptions to standardized secure errors
    3. Ensures sensitive information isn't leaked in error messages

    Args:
        func: The function to decorate
        error_category (ErrorCategory, optional): Default error category for exceptions

    Returns:
        The decorated function with standardized error handling
    """

    def decorator(f):
        @functools.wraps(f)
        def wrapper(*args, **kwargs):
            # Check if debug mode is enabled for raw exception passthrough
            if is_debug_passthrough_enabled():
                # In debug mode, execute function without error wrapping
                return f(*args, **kwargs)

            # Add random timing jitter before execution
            add_timing_jitter()

            try:
                # Execute the wrapped function
                result = f(*args, **kwargs)

                # Add random timing jitter after successful execution
                add_timing_jitter()

                return result

            except SecureError:
                # If it's already a secure error, just re-raise it
                # Add jitter before re-raising
                add_timing_jitter()
                raise

            except ValueError as e:
                # Otherwise, assume validation error for ValueError
                # Add jitter before raising standardized error
                add_timing_jitter()

                if isinstance(e, UserFacingRefusal):
                    # gitlab#403: the reason of a refused request reaches the user
                    raise RefusalError(details=str(e), original_exception=e)

                # Get details only in debug mode
                details = str(e) if error_details_enabled() else None

                raise ValidationError(details=details, original_exception=e)

            except Exception as e:
                # Generic exception handling with appropriate categorization
                # Add jitter before raising standardized error
                add_timing_jitter()

                # Get details only in debug mode
                details = str(e) if error_details_enabled() else None

                # Choose the appropriate error type based on the provided category
                # or infer it from context
                if error_category == ErrorCategory.ENCRYPTION:
                    raise EncryptionError(details=details, original_exception=e)
                elif error_category == ErrorCategory.DECRYPTION:
                    raise DecryptionError(details=details, original_exception=e)
                elif error_category == ErrorCategory.AUTHENTICATION:
                    raise AuthenticationError(details=details, original_exception=e)
                elif error_category == ErrorCategory.KEY_DERIVATION:
                    raise KeyDerivationError(details=details, original_exception=e)
                elif error_category == ErrorCategory.MEMORY:
                    raise MemoryError(details=details, original_exception=e)
                elif error_category == ErrorCategory.PLATFORM:
                    raise PlatformError(details=details, original_exception=e)
                elif error_category == ErrorCategory.PERMISSION:
                    raise PermissionError(details=details, original_exception=e)
                elif error_category == ErrorCategory.CONFIGURATION:
                    raise ConfigurationError(details=details, original_exception=e)
                elif error_category == ErrorCategory.KEYSTORE:
                    # Instead of using the delayed mechanism, directly import and use KeystoreError
                    # This avoids issues with forward references and local variable scope
                    # Direct import solves the circular import issue
                    raise KeystoreError(details=details, original_exception=e)
                else:
                    # Default to internal error if category not specified
                    raise InternalError(details=details, original_exception=e)

            # No need for additional error handling here since we raise KeystoreError directly

        return wrapper

    # Allow decorator to be used with or without arguments
    if func is not None:
        return decorator(func)
    return decorator


def secure_decrypt_error_handler(f):
    """Specialized error handler for decryption operations."""
    return secure_error_handler(f, ErrorCategory.DECRYPTION)


def secure_encrypt_error_handler(f):
    """Specialized error handler for encryption operations."""
    return secure_error_handler(f, ErrorCategory.ENCRYPTION)


def secure_key_derivation_error_handler(f):
    """Specialized error handler for key derivation operations."""
    return secure_error_handler(f, ErrorCategory.KEY_DERIVATION)


def secure_authentication_error_handler(f):
    """Specialized error handler for authentication operations."""
    return secure_error_handler(f, ErrorCategory.AUTHENTICATION)


def secure_memory_error_handler(f):
    """Specialized error handler for secure memory operations."""
    return secure_error_handler(f, ErrorCategory.MEMORY)


def secure_keystore_error_handler(f):
    """Specialized error handler for keystore operations."""
    return secure_error_handler(f, ErrorCategory.KEYSTORE)


# Keystore Exceptions
class KeystoreError(SecureError):
    """Base exception for keystore operations."""

    def __init__(self, details=None, original_exception=None):
        super().__init__(ErrorCategory.KEYSTORE, details, original_exception)


class KeystorePasswordError(KeystoreError):
    """Exception for keystore password errors."""

    def __init__(self, details=None, original_exception=None):
        super().__init__(details, original_exception)


class KeyNotFoundError(KeystoreError):
    """Exception for key not found in keystore."""

    def __init__(self, details=None, original_exception=None):
        super().__init__(details, original_exception)


class KeystoreCorruptedError(KeystoreError):
    """Exception for corrupted keystore files."""

    def __init__(self, details=None, original_exception=None):
        super().__init__(details, original_exception)


class KeystoreVersionError(KeystoreError):
    """Exception for unsupported keystore versions."""

    def __init__(self, details=None, original_exception=None):
        super().__init__(details, original_exception)


class KeystoreIntegrityError(KeystoreError):
    """Exception for keystore integrity (MAC) verification failures.

    Raised when the keystore content does not match its integrity MAC,
    i.e. the file was tampered with or corrupted after it was written.
    Distinct from KeystorePasswordError: the password was verified to be
    correct, but the authenticated structure check failed.
    """

    def __init__(self, details=None, original_exception=None):
        super().__init__(details, original_exception)


def secure_keystore_error_handler(f):
    """Specialized error handler for keystore operations."""
    return secure_error_handler(f, ErrorCategory.KEYSTORE)


def constant_time_compare(a, b):
    """
    Perform a constant-time comparison of two byte sequences.

    This function ensures that the comparison takes exactly the same amount
    of time regardless of how similar the sequences are, to prevent timing
    side-channel attacks.

    Args:
        a (bytes-like): First byte sequence
        b (bytes-like): Second byte sequence

    Returns:
        bool: True if the sequences match, False otherwise
    """
    # Use the centralized implementation in secure_ops to ensure consistency
    # Import locally to avoid circular imports
    from .secure_ops import constant_time_compare as _constant_time_compare

    return _constant_time_compare(a, b)


def constant_time_pkcs7_unpad(padded_data, block_size=16):
    """
    Perform PKCS#7 unpadding in constant time to prevent padding oracle attacks.

    This function ensures that the unpadding operation takes the same amount
    of time regardless of whether the padding is valid or not, to prevent
    timing side-channel attacks that could be used in padding oracle attacks.

    Args:
        padded_data (bytes): The padded data to unpad
        block_size (int): The block size used for padding (default is 16 bytes)

    Returns:
        tuple: (unpadded_data, is_valid_padding)

    Note:
        Unlike standard PKCS#7 unpadding which raises exceptions for invalid
        padding, this function returns a tuple with the potentially unpadded
        data and a boolean indicating if the padding was valid.
    """
    # Use the centralized implementation in secure_ops to ensure consistency
    # Import locally to avoid circular imports
    from .secure_ops import constant_time_pkcs7_unpad as _constant_time_pkcs7_unpad

    return _constant_time_pkcs7_unpad(padded_data, block_size)
