#!/usr/bin/env python3
"""Shared helpers for the HMAC-SHA1 challenge-response HSM family (gitlab#324).

The YubiKey and OnlyKey plugins speak the same HMAC-SHA1 challenge-response
protocol and are interchangeable within a fleet (``HSM_COMPATIBLE_FAMILIES``
in ``crypt_core``). Everything here is deliberately shared by both so a file
encrypted with one device keeps decrypting with the other:

* :func:`normalise_cr_pepper` turns the raw 20-byte HMAC-SHA1 response into
  the pepper that enters the key derivation. ``"hkdf-sha256-v1"`` runs it
  through HKDF-SHA256 (salt = the challenge, fixed domain-separation label)
  into a 32-byte pepper. ``"raw"`` returns the response itself — that is what
  every file written before this scheme existed expects, so it stays
  supported unchanged.
* :func:`select_bound_device` picks the device to challenge. A device the
  user named (``--hsm-serial`` / ``OPENSSL_ENCRYPT_HSM_SERIAL``) wins, then a
  recorded binding; without either, more than one connected device is refused
  instead of silently taking whichever enumerated first.
* :func:`new_device_tag` / :func:`device_tag_matches` implement the binding
  that names the device without storing its serial (gitlab#355): a salted
  Argon2id digest of the serial, written as ``hsm_config.device_tag``. A
  cleartext ``hsm_config.device_serial`` stays readable.

The derivation in use is recorded by the writer (``encryption.hsm_config
.pepper_derivation`` in file metadata, ``pepper_derivation`` in an identity's
HSM protection config) and handed back to the plugin via
``context.config["pepper_derivation"]``; absent means ``"raw"``.
"""

import base64
import binascii
import hmac
import logging
import os
import re
import secrets
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

logger = logging.getLogger(__name__)

#: Legacy: the HMAC-SHA1 response itself is the pepper (files written before gitlab#324).
CR_PEPPER_DERIVATION_RAW = "raw"
#: HKDF-SHA256(ikm=response, salt=challenge, info=label, L=32).
CR_PEPPER_DERIVATION_HKDF_V1 = "hkdf-sha256-v1"
CR_PEPPER_DERIVATIONS = frozenset({CR_PEPPER_DERIVATION_RAW, CR_PEPPER_DERIVATION_HKDF_V1})

#: Length of the normalised pepper (HKDF output).
CR_PEPPER_LENGTH = 32
#: Length of an HMAC-SHA1 response; anything else is a broken device or transport.
CR_RESPONSE_LENGTH = 20

#: Domain-separation label — shared by every plugin in the family on purpose.
CR_PEPPER_HKDF_INFO = b"openssl_encrypt/hsm/hmac-sha1-challenge-response/pepper/v1"

#: plugin_ids that speak this contract (interchangeable within a fleet).
CR_FAMILY_PLUGIN_IDS = frozenset({"yubikey_hsm", "onlykey_hsm"})

#: Context / metadata key names.
CONFIG_KEY_DERIVATION = "pepper_derivation"
CONFIG_KEY_SERIAL = "device_serial"
#: Salted digest that stands in for the serial (gitlab#355).
CONFIG_KEY_DEVICE_TAG = "device_tag"

_SERIAL_MAX = 2**63 - 1

#: The only device-tag scheme: Argon2id(secret = label || decimal serial,
#: salt = 16 random bytes, t=3, m=64 MiB, p=1, 16-byte digest). A serial has
#: well under 32 bits, so a fast digest would be reversed by enumeration in
#: seconds; the memory-hard one makes that cost CPU-weeks per file while a
#: reader pays it once per connected device. Whoever already knows a serial
#: can still confirm it against a file with one evaluation.
DEVICE_TAG_SCHEME = "argon2id-v1"
DEVICE_TAG_LABEL = b"openssl_encrypt/hsm/device-tag/v1\x00"
DEVICE_TAG_SALT_LENGTH = 16
DEVICE_TAG_DIGEST_LENGTH = 16
DEVICE_TAG_TIME_COST = 3
DEVICE_TAG_MEMORY_KIB = 65536
DEVICE_TAG_PARALLELISM = 1
_DEVICE_TAG_KEYS = frozenset({"scheme", "salt", "digest"})
_DEVICE_TAG_SCHEME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_DEVICE_TAG_MAX_MEMBERS = 8
_DEVICE_TAG_MAX_TEXT = 256

#: Environment variable naming the device to challenge (same meaning as --hsm-serial).
EXPLICIT_SERIAL_ENV = "OPENSSL_ENCRYPT_HSM_SERIAL"

_explicit_serial: Optional[int] = None


def requested_derivation(config: Mapping[str, Any]) -> str:
    """Return the pepper derivation a caller asked for in ``context.config``.

    Args:
        config: The plugin security context's ``config`` mapping.

    Returns:
        One of :data:`CR_PEPPER_DERIVATIONS`; absent / ``None`` means
        :data:`CR_PEPPER_DERIVATION_RAW` (legacy files and identities).

    Raises:
        ValueError: If the value is not a known derivation name.
    """
    value = config.get(CONFIG_KEY_DERIVATION)
    if value is None:
        return CR_PEPPER_DERIVATION_RAW
    if not isinstance(value, str) or value not in CR_PEPPER_DERIVATIONS:
        raise ValueError("unsupported HSM pepper derivation requested")
    return value


def requested_serial(config: Mapping[str, Any]) -> Optional[int]:
    """Return the device serial a caller wants the challenge bound to, if any.

    Args:
        config: The plugin security context's ``config`` mapping.

    Returns:
        The serial as ``int``, or ``None`` when no binding was requested.

    Raises:
        ValueError: If the value is present but not a non-negative integer.
    """
    value = config.get(CONFIG_KEY_SERIAL)
    if value is None:
        return None
    if not is_valid_serial(value):
        raise ValueError("invalid HSM device serial requested")
    return value


def is_valid_serial(value: Any) -> bool:
    """True for a non-negative integer (not ``bool``) that fits a signed 64-bit field."""
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= _SERIAL_MAX


def _decode_tag_field(value: Any, length: int) -> Optional[bytes]:
    """Decode one base64 field of a device tag; ``None`` unless it is exactly ``length`` bytes."""
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError):
        return None
    return raw if len(raw) == length else None


def is_valid_device_tag(value: Any) -> bool:
    """True for a well-formed ``hsm_config.device_tag`` mapping.

    Args:
        value: The candidate (untrusted file metadata on decrypt).

    Returns:
        True when it is a dict with exactly ``scheme`` / ``salt`` / ``digest``,
        the known scheme, and base64 fields of the fixed lengths.
    """
    if not isinstance(value, dict) or set(value) != _DEVICE_TAG_KEYS:
        return False
    if value.get("scheme") != DEVICE_TAG_SCHEME:
        return False
    return (
        _decode_tag_field(value.get("salt"), DEVICE_TAG_SALT_LENGTH) is not None
        and _decode_tag_field(value.get("digest"), DEVICE_TAG_DIGEST_LENGTH) is not None
    )


def is_wellformed_device_tag(value: Any) -> bool:
    """True for a device tag a reader may accept, of this scheme or a later one.

    The tag only selects a device, so a tag of a scheme this version does not
    know is not a reason to refuse the file: it names no device here. It must
    still look like a tag (a small object of short strings with a scheme
    name); the known scheme must be fully valid.

    Args:
        value: The candidate (untrusted file metadata).

    Returns:
        True when the value is a valid tag of the known scheme, or a small
        string-only object naming another scheme.
    """
    if not isinstance(value, dict) or not 1 <= len(value) <= _DEVICE_TAG_MAX_MEMBERS:
        return False
    scheme = value.get("scheme")
    if not isinstance(scheme, str) or not _DEVICE_TAG_SCHEME_RE.match(scheme):
        return False
    if scheme == DEVICE_TAG_SCHEME:
        return is_valid_device_tag(value)
    return all(
        isinstance(key, str)
        and len(key) <= 32
        and isinstance(member, str)
        and len(member) <= _DEVICE_TAG_MAX_TEXT
        for key, member in value.items()
    )


def _device_tag_digest(serial: int, salt: bytes) -> bytes:
    """Argon2id digest of ``serial`` under ``salt`` (see :data:`DEVICE_TAG_SCHEME`)."""
    from argon2.low_level import Type, hash_secret_raw

    return hash_secret_raw(
        secret=DEVICE_TAG_LABEL + str(serial).encode("ascii"),
        salt=salt,
        time_cost=DEVICE_TAG_TIME_COST,
        memory_cost=DEVICE_TAG_MEMORY_KIB,
        parallelism=DEVICE_TAG_PARALLELISM,
        hash_len=DEVICE_TAG_DIGEST_LENGTH,
        type=Type.ID,
    )


def new_device_tag(serial: int) -> Dict[str, str]:
    """Build the ``hsm_config.device_tag`` value for a device serial.

    Args:
        serial: The device serial (a valid serial, see :func:`is_valid_serial`).

    Returns:
        ``{"scheme": "argon2id-v1", "salt": <base64>, "digest": <base64>}``
        with a fresh random salt.

    Raises:
        ValueError: ``serial`` is not a valid serial.
    """
    if not is_valid_serial(serial):
        raise ValueError("invalid HSM device serial")
    salt = secrets.token_bytes(DEVICE_TAG_SALT_LENGTH)
    return {
        "scheme": DEVICE_TAG_SCHEME,
        "salt": base64.b64encode(salt).decode("ascii"),
        "digest": base64.b64encode(_device_tag_digest(serial, salt)).decode("ascii"),
    }


def device_tag_matches(tag: Mapping[str, Any], serial: Optional[int]) -> bool:
    """Whether ``serial`` is the device a ``device_tag`` names.

    Args:
        tag: A value accepted by :func:`is_valid_device_tag`.
        serial: A connected device's serial, or ``None`` when it exposes none.

    Returns:
        True on a match; False for a device without a serial, a malformed tag,
        or when the Argon2 library is not installed (nothing can be matched).
    """
    if serial is None or not is_valid_serial(serial) or not is_valid_device_tag(tag):
        return False
    salt = _decode_tag_field(tag["salt"], DEVICE_TAG_SALT_LENGTH)
    digest = _decode_tag_field(tag["digest"], DEVICE_TAG_DIGEST_LENGTH)
    if salt is None or digest is None:
        return False
    try:
        candidate = _device_tag_digest(serial, salt)
    except ImportError:
        return False
    return hmac.compare_digest(candidate, digest)


def requested_device_tag(config: Mapping[str, Any]) -> Optional[Mapping[str, Any]]:
    """Return the device tag a caller wants the challenge bound to, if any.

    Args:
        config: The plugin security context's ``config`` mapping.

    Returns:
        The tag mapping, or ``None`` when none was requested.

    Raises:
        ValueError: If the value is present but malformed.
    """
    value = config.get(CONFIG_KEY_DEVICE_TAG)
    if value is None:
        return None
    if not is_valid_device_tag(value):
        raise ValueError("invalid HSM device tag requested")
    return value


def parse_serial_text(text: str) -> int:
    """Parse a device serial given by the user (``--hsm-serial`` or the environment).

    Args:
        text: Decimal digits.

    Returns:
        The serial.

    Raises:
        ValueError: Not a plain non-negative decimal number in range. The
            message never repeats the input.
    """
    if not isinstance(text, str) or not text.isascii() or not text.isdigit() or len(text) > 19:
        raise ValueError("an HSM device serial is a non-negative decimal number")
    value = int(text)
    if not is_valid_serial(value):
        raise ValueError("an HSM device serial is a non-negative decimal number")
    return value


def set_explicit_device_serial(serial: Optional[int]) -> None:
    """Name the device every challenge-response plugin must use in this process.

    Args:
        serial: The serial chosen with ``--hsm-serial``, or ``None`` to clear.

    Raises:
        ValueError: ``serial`` is neither ``None`` nor a valid serial.
    """
    global _explicit_serial
    if serial is not None and not is_valid_serial(serial):
        raise ValueError("invalid HSM device serial")
    _explicit_serial = serial


def explicit_device_serial() -> Optional[int]:
    """The device the user named, from ``--hsm-serial`` or :data:`EXPLICIT_SERIAL_ENV`.

    Returns:
        The serial, or ``None`` when the user named no device.

    Raises:
        HSMDeviceSelectionError: The environment variable is set to something
            that is not a serial (fail closed, never another device).
    """
    if _explicit_serial is not None:
        return _explicit_serial
    text = os.environ.get(EXPLICIT_SERIAL_ENV)
    if text is None or text == "":
        return None
    try:
        return parse_serial_text(text)
    except ValueError:
        raise HSMDeviceSelectionError(f"{EXPLICIT_SERIAL_ENV} is not a device serial") from None


def normalise_cr_pepper(response: bytes, challenge: bytes, derivation: str) -> bytes:
    """Turn an HMAC-SHA1 challenge-response into the pepper for key derivation.

    Args:
        response: The device's HMAC-SHA1 response (20 bytes).
        challenge: The challenge that was sent (the encryption salt / identity
            challenge); it salts the HKDF so the pepper is bound to it.
        derivation: :data:`CR_PEPPER_DERIVATION_RAW` or
            :data:`CR_PEPPER_DERIVATION_HKDF_V1`.

    Returns:
        The pepper bytes: the response itself for ``"raw"``, 32 HKDF bytes for
        ``"hkdf-sha256-v1"``.

    Raises:
        ValueError: Unknown derivation, or a response that is not 20 bytes.
    """
    if not isinstance(response, (bytes, bytearray)) or len(response) != CR_RESPONSE_LENGTH:
        raise ValueError("challenge-response returned something other than an HMAC-SHA1 response")
    if derivation == CR_PEPPER_DERIVATION_RAW:
        return bytes(response)
    if derivation == CR_PEPPER_DERIVATION_HKDF_V1:
        return HKDF(
            algorithm=hashes.SHA256(),
            length=CR_PEPPER_LENGTH,
            salt=bytes(challenge),
            info=CR_PEPPER_HKDF_INFO,
        ).derive(bytes(response))
    raise ValueError("unsupported HSM pepper derivation")


class HSMDeviceSelectionError(RuntimeError):
    """No device could be chosen: several are connected, or the named one is absent.

    A ``RuntimeError`` so existing handling keeps working; typed so callers
    that fold other failures into "no slot configured" can let this one
    through with its message (gitlab#355).
    """


class HSMBackendUnavailableError(RuntimeError):
    """The installed backend library no longer ships what an HSM plugin needs.

    gitlab#375: raised by the OnlyKey plugin when a private yubikey-manager
    symbol it relies on is missing. Callers that fold other failures into
    "no slot configured" re-raise this one so the install hint reaches the
    user instead of a misleading slot message.
    """


def select_bound_device(
    entries: Sequence[Tuple[Any, Optional[int]]],
    wanted_serial: Optional[int],
    device_label: str,
    wanted_tag: Optional[Mapping[str, Any]] = None,
    explicit_serial: Optional[int] = None,
) -> Tuple[Any, Optional[int]]:
    """Choose the device to challenge from the enumerated ``(device, serial)`` pairs.

    Rules:

    * no device: refuse;
    * an ``explicit_serial`` (the user named a device): that device, and
      nothing else - refuse when it is not connected;
    * a ``wanted_serial`` or ``wanted_tag`` that is connected: that device;
    * otherwise exactly one device: use it (a fleet device holding the same
      secret may stand in for the recorded one, or no binding was recorded);
    * otherwise: refuse - picking ``devices[0]`` would derive a pepper from an
      arbitrary device and fail (or, worse, succeed) silently.

    No serial is logged. The refusal for a recorded cleartext serial names it,
    because it is already printed by ``--info`` for such a file.

    Args:
        entries: ``(device, serial)`` pairs; ``serial`` is ``None`` when the
            device does not expose one (OnlyKey, serial-hidden YubiKeys).
        wanted_serial: Serial recorded at encryption time, or ``None``.
        device_label: ``"YubiKey"`` / ``"OnlyKey"`` for messages.
        wanted_tag: ``hsm_config.device_tag`` recorded at encryption time, or ``None``.
        explicit_serial: Serial the user named for this run, or ``None``.

    Returns:
        The chosen ``(device, serial)`` pair.

    Raises:
        HSMDeviceSelectionError: Several devices and none can be bound, or
            the named device is not connected.
        RuntimeError: No device.
    """
    if not entries:
        raise RuntimeError(f"No {device_label} device found")
    if explicit_serial is not None:
        for device, serial in entries:
            if serial is not None and serial == explicit_serial:
                return device, serial
        raise HSMDeviceSelectionError(
            f"No connected {device_label} has the serial given with --hsm-serial / "
            f"{EXPLICIT_SERIAL_ENV}. Devices that do not expose a serial cannot be "
            f"chosen this way."
        )
    if wanted_serial is not None:
        for device, serial in entries:
            if serial is not None and serial == wanted_serial:
                return device, serial
    if wanted_tag is not None:
        for device, serial in entries:
            if device_tag_matches(wanted_tag, serial):
                return device, serial
    if len(entries) == 1:
        device, serial = entries[0]
        if wanted_serial is not None or wanted_tag is not None:
            logger.info(
                f"The {device_label} this file was encrypted with is not connected; "
                f"using the only connected {device_label}"
            )
        return device, serial
    if any(serial is not None for _, serial in entries):
        hint = (
            f"Connect only the device that holds the secret, or name one with "
            f"--hsm-serial / {EXPLICIT_SERIAL_ENV}, and retry."
        )
    else:
        hint = "Connect only the device that holds the secret and retry."
    if wanted_serial is not None:
        raise HSMDeviceSelectionError(
            f"{len(entries)} {device_label} devices are connected and none has serial "
            f"{wanted_serial} (the device this file was encrypted with). {hint}"
        )
    if wanted_tag is not None:
        raise HSMDeviceSelectionError(
            f"{len(entries)} {device_label} devices are connected and none is the device "
            f"this file was encrypted with. {hint}"
        )
    raise HSMDeviceSelectionError(f"{len(entries)} {device_label} devices are connected. {hint}")
