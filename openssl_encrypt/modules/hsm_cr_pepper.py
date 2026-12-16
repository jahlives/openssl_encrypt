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
* :func:`select_bound_device` picks the device to challenge. A recorded
  serial wins; without one, more than one connected device is refused instead
  of silently taking whichever enumerated first.

The derivation in use is recorded by the writer (``encryption.hsm_config
.pepper_derivation`` in file metadata, ``pepper_derivation`` in an identity's
HSM protection config) and handed back to the plugin via
``context.config["pepper_derivation"]``; absent means ``"raw"``.
"""

import logging
from typing import Any, Mapping, Optional, Sequence, Tuple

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

_SERIAL_MAX = 2**63 - 1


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
) -> Tuple[Any, Optional[int]]:
    """Choose the device to challenge from the enumerated ``(device, serial)`` pairs.

    Rules:

    * no device: refuse;
    * a ``wanted_serial`` that is connected: that device;
    * otherwise exactly one device: use it (a fleet device holding the same
      secret may stand in for the recorded one, or no binding was recorded);
    * otherwise: refuse — picking ``devices[0]`` would derive a pepper from an
      arbitrary device and fail (or, worse, succeed) silently.

    Args:
        entries: ``(device, serial)`` pairs; ``serial`` is ``None`` when the
            device does not expose one (OnlyKey, serial-hidden YubiKeys).
        wanted_serial: Serial recorded at encryption time, or ``None``.
        device_label: ``"YubiKey"`` / ``"OnlyKey"`` for messages.

    Returns:
        The chosen ``(device, serial)`` pair.

    Raises:
        RuntimeError: No device, or more than one and none can be bound.
    """
    if not entries:
        raise RuntimeError(f"No {device_label} device found")
    if wanted_serial is not None:
        for device, serial in entries:
            if serial is not None and serial == wanted_serial:
                return device, serial
    if len(entries) == 1:
        device, serial = entries[0]
        if wanted_serial is not None:
            logger.info(
                f"{device_label} with serial {wanted_serial} is not connected; using the only "
                f"connected {device_label} (serial {serial if serial is not None else 'unknown'})"
            )
        return device, serial
    if wanted_serial is not None:
        raise RuntimeError(
            f"{len(entries)} {device_label} devices are connected and none has serial "
            f"{wanted_serial} (the device this file was encrypted with). Connect only the "
            f"device that holds the secret and retry."
        )
    raise RuntimeError(
        f"{len(entries)} {device_label} devices are connected. Connect only the device "
        f"that holds the secret and retry."
    )
