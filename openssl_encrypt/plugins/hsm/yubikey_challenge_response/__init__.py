#!/usr/bin/env python3
"""
Yubikey Challenge-Response HSM Plugin

This plugin implements hardware-bound key derivation using Yubikey's
Challenge-Response mode (HMAC-SHA1). It enhances encryption security by
adding a hardware-specific pepper value that cannot be extracted from
the encrypted file.

Security Model:
- Salt from encryption is used as Challenge to Yubikey
- Yubikey's HMAC-SHA1 Response is normalised into the hsm_pepper
  (HKDF-SHA256 with a domain-separation label, gitlab#324; files written
  before that scheme carry the raw response and keep decrypting)
- Pepper is combined with password+salt in key derivation
- Pepper is NEVER stored - requires Yubikey present for decryption
- The device serial is recorded with the file so the same device is
  challenged on decryption; with several devices connected and no usable
  binding the plugin refuses rather than guessing

Supported Modes:
- Auto-detection: Automatically finds Yubikey slot with Challenge-Response configured
- Manual slot: Specify slot 1 or 2 via configuration

Requirements:
- yubikey-manager library (ykman)
- Yubikey with Challenge-Response configured (OATH-HOTP or Yubico OTP slot)

Usage:
    encrypt --hsm yubikey file.txt file.enc
    encrypt --hsm yubikey --hsm-slot 1 file.txt file.enc
"""

import logging
from typing import Any, Dict, List, Optional, Set, Tuple

from ....modules.crypt_utils import eprint, tty_clear_line, tty_write
from ....modules.hsm_cr_pepper import (
    HSMDeviceSelectionError,
    explicit_device_serial,
    is_valid_serial,
    normalise_cr_pepper,
    requested_derivation,
    requested_device_tag,
    requested_serial,
    select_bound_device,
)
from ....modules.plugin_system.plugin_base import (
    HSMPlugin,
    PluginCapability,
    PluginResult,
    PluginSecurityContext,
)

logger = logging.getLogger(__name__)

_DEVICE_LABEL = "Yubikey"


class YubikeyHSMPlugin(HSMPlugin):
    """
    Yubikey Challenge-Response HSM plugin for hardware-bound key derivation.
    """

    def __init__(self):
        super().__init__(
            plugin_id="yubikey_hsm", name="Yubikey Challenge-Response HSM", version="1.0.0"
        )
        self._ykman_available = None
        self._cached_slot = None

    def get_required_capabilities(self) -> Set[PluginCapability]:
        """Yubikey HSM requires no file system capabilities."""
        return {PluginCapability.ACCESS_CONFIG, PluginCapability.WRITE_LOGS}

    def get_description(self) -> str:
        return (
            "Hardware-bound key derivation using Yubikey Challenge-Response mode. "
            "Enhances encryption security by adding a hardware-specific pepper value "
            "derived from Yubikey HMAC-SHA1 Challenge-Response."
        )

    def _check_ykman_available(self) -> bool:
        """Check if yubikey-manager is available."""
        if self._ykman_available is None:
            try:
                import ykman  # noqa: F401

                self._ykman_available = True
            except ImportError:
                self._ykman_available = False
        return self._ykman_available

    def _list_devices(self) -> List[Tuple[Any, Optional[int]]]:
        """Enumerate connected Yubikeys as ``(device, serial)`` pairs.

        ``ykman.device.list_all_devices`` returns ``(device, DeviceInfo)``
        tuples on current versions (older ones returned bare devices, or the
        list wrapped in a ``(list, state)`` tuple). The serial is taken from
        ``DeviceInfo.serial`` and is ``None`` whenever it is not an integer
        (hidden serial, unknown API shape).

        Returns:
            One ``(device, serial)`` pair per connected Yubikey.
        """
        from ykman.device import list_all_devices

        result = list_all_devices()
        devices = result if isinstance(result, list) else result[0]
        entries: List[Tuple[Any, Optional[int]]] = []
        for entry in devices:
            if isinstance(entry, tuple):
                device = entry[0]
                serial = getattr(entry[1], "serial", None) if len(entry) > 1 else None
            else:
                device, serial = entry, None
            entries.append((device, serial if is_valid_serial(serial) else None))
        return entries

    def _select_device(
        self, wanted_serial: Optional[int] = None, wanted_tag: Optional[Any] = None
    ) -> Tuple[Any, Optional[int]]:
        """Pick the Yubikey to challenge (see ``hsm_cr_pepper.select_bound_device``).

        Args:
            wanted_serial: Serial recorded with the file, or ``None``.
            wanted_tag: Device tag recorded with the file, or ``None``.

        Returns:
            ``(device, serial)`` of the chosen Yubikey.

        Raises:
            RuntimeError: No Yubikey, or several and none can be bound.
        """
        return select_bound_device(
            self._list_devices(),
            wanted_serial,
            _DEVICE_LABEL,
            wanted_tag=wanted_tag,
            explicit_serial=explicit_device_serial(),
        )

    def _find_challenge_response_slot(self, device: Any = None) -> Optional[int]:
        """
        Auto-detect which Yubikey slot has Challenge-Response configured.

        Args:
            device: The Yubikey to probe; selected via ``_select_device`` when
                omitted (refusing an ambiguous multi-device setup).

        Returns:
            Slot number (1 or 2) or None if not found
        """
        try:
            from yubikit.core.otp import OtpConnection
            from yubikit.yubiotp import YubiOtpSession

            if device is None:
                device, _ = self._select_device()

            # Open connection and check slots via OTP (HID) interface
            with device.open_connection(OtpConnection) as conn:
                session = YubiOtpSession(conn)

                # Get config state once
                config = session.get_config_state()

                # Check both slots - try to use them, not just check if configured
                # because is_configured() doesn't tell us if it's Challenge-Response
                for slot in [1, 2]:
                    if config.is_configured(slot):
                        # Try a test challenge to verify it's actually Challenge-Response
                        try:
                            test_challenge = b"\x00" * 16
                            session.calculate_hmac_sha1(slot, test_challenge)
                            self.logger.info(f"Challenge-Response found on slot {slot}")
                            return slot
                        except Exception as e:
                            error_msg = str(e).lower()
                            # If it timed out waiting for touch, that means it IS Challenge-Response
                            # (just configured to require touch)
                            if "timeout" in error_msg or "touch" in error_msg:
                                self.logger.info(
                                    f"Challenge-Response found on slot {slot} (requires touch)"
                                )
                                return slot
                            # Otherwise it's probably not Challenge-Response
                            self.logger.debug(
                                f"Slot {slot} configured but not for Challenge-Response: {e}"
                            )
                            continue

            return None

        except HSMDeviceSelectionError:
            raise  # gitlab#355: "several devices" is not "no slot configured"
        except Exception as e:
            self.logger.error(f"Error detecting Yubikey slot: {e}")
            return None

    def _calculate_challenge_response(
        self, challenge: bytes, slot: int, device: Any = None
    ) -> bytes:
        """
        Perform Challenge-Response operation with Yubikey.

        Args:
            challenge: Challenge bytes (salt)
            slot: Yubikey slot (1 or 2)
            device: The Yubikey to challenge; selected via ``_select_device``
                when omitted (refusing an ambiguous multi-device setup).

        Returns:
            Response bytes (the raw 20-byte HMAC-SHA1; see ``get_hsm_pepper``
            for the normalisation into the pepper)

        Raises:
            Exception: If Yubikey operation fails
        """
        try:
            from yubikit.core.otp import OtpConnection
            from yubikit.yubiotp import YubiOtpSession

            if device is None:
                device, _ = self._select_device()

            # Perform Challenge-Response via OTP (HID) interface
            with device.open_connection(OtpConnection) as conn:
                session = YubiOtpSession(conn)

                # Prompt user to touch Yubikey if required
                self.logger.info(f"Performing Challenge-Response on slot {slot}...")
                try:
                    self.logger.info("👆 Touch your Yubikey if touch is required")
                except UnicodeEncodeError:
                    self.logger.info("Touch your Yubikey if touch is required")

                # Calculate response (HMAC-SHA1)
                # Yubikey Challenge-Response produces 20-byte HMAC-SHA1
                response = session.calculate_hmac_sha1(slot, challenge)

                self.logger.info(
                    f"Challenge-Response successful: "
                    f"challenge={len(challenge)} bytes, "
                    f"response={len(response)} bytes"
                )

                return response

        except ImportError as e:
            raise RuntimeError(
                f"yubikey-manager library not installed: {e}. "
                f"Install with: pip install yubikey-manager"
            )
        except Exception as e:
            import traceback

            error_details = f"{type(e).__name__}: {str(e)}\n{traceback.format_exc()}"
            self.logger.error(f"Challenge-Response exception details: {error_details}")
            raise RuntimeError(f"Yubikey Challenge-Response failed: {str(e)}") from e

    def get_hsm_pepper(self, salt: bytes, context: PluginSecurityContext) -> PluginResult:
        """
        Derive HSM pepper from salt using Yubikey Challenge-Response.

        ``context.config`` may carry ``slot`` (1 or 2), ``pepper_derivation``
        (``"hkdf-sha256-v1"`` for new files, absent/``"raw"`` for files written
        before gitlab#324) and ``device_serial`` (the Yubikey the file was
        encrypted with). The result reports the derivation and serial actually
        used so the writer can record them.

        Args:
            salt: The encryption salt (16 bytes) to use as challenge
            context: Security context with optional slot / binding configuration

        Returns:
            PluginResult with hsm_pepper in data['hsm_pepper'], plus
            data['slot'], data['pepper_derivation'] and data['device_serial']
        """
        try:
            # Check if yubikey-manager is available
            if not self._check_ykman_available():
                return PluginResult.error_result(
                    "yubikey-manager library not installed. "
                    "Install with: pip install yubikey-manager"
                )

            # Validate salt
            if not salt or len(salt) != 16:
                return PluginResult.error_result(
                    f"Invalid salt length: expected 16 bytes, got {len(salt) if salt else 0}"
                )

            # Binding requested by the caller (gitlab#324). Both values come from
            # file metadata on decrypt: fail closed on anything unexpected.
            try:
                derivation = requested_derivation(context.config)
                wanted_serial = requested_serial(context.config)
                wanted_tag = requested_device_tag(context.config)
            except ValueError as e:
                return PluginResult.error_result(str(e))

            # Determine slot (manual or auto-detect)
            slot = context.config.get("slot")

            if slot:
                # Manual slot specified
                if slot not in [1, 2]:
                    return PluginResult.error_result(
                        f"Invalid Yubikey slot: {slot}. Must be 1 or 2."
                    )
                self.logger.info(f"Using manually specified slot {slot}")

            # Pick the device once; slot detection and the challenge use the same one.
            device, serial = self._select_device(wanted_serial, wanted_tag)

            if not slot:
                # Auto-detect slot
                if self._cached_slot:
                    slot = self._cached_slot
                    self.logger.info(f"Using cached slot {slot}")
                else:
                    self.logger.info("Auto-detecting Challenge-Response slot...")
                    slot = self._find_challenge_response_slot(device)

                    if not slot:
                        return PluginResult.error_result(
                            "No Yubikey with Challenge-Response found. "
                            "Configure Challenge-Response on your Yubikey or specify slot with --hsm-slot"
                        )

                    self._cached_slot = slot
                    self.logger.info(f"Auto-detected slot {slot}")

            # Perform Challenge-Response
            self.logger.info(f"Performing Challenge-Response with Yubikey slot {slot}...")
            # Prompt for touch. tty_write goes to the controlling terminal so it
            # is visible regardless of stdout/stderr redirection. When it reaches
            # a REAL terminal (returns True, i.e. not the stderr fallback), also
            # echo the prompt on stderr so a GUI/subprocess that captures stderr
            # -- and cannot read /dev/tty -- can surface a touch prompt too. The
            # guard avoids a duplicate line in the no-tty (stderr-fallback) case.
            # The slot number is not secret; no key material is emitted.
            if tty_write(f"👆 Touch your Yubikey now (slot {slot})...\n"):
                # flush so the GUI sees it BEFORE the blocking CR call, even when
                # stderr is a pipe (block-buffered).
                eprint(f"Touch your Yubikey now (slot {slot})...", flush=True)
            response = self._calculate_challenge_response(salt, slot, device)
            tty_clear_line()

            # Normalise the 20-byte HMAC-SHA1 response into the pepper (gitlab#324)
            pepper = normalise_cr_pepper(response, salt, derivation)

            return PluginResult.success_result(
                f"Yubikey Challenge-Response successful (slot {slot})",
                data={
                    "hsm_pepper": pepper,
                    "slot": slot,
                    "pepper_derivation": derivation,
                    "device_serial": serial,
                },
            )

        except Exception as e:
            error_msg = f"Yubikey HSM plugin error: {str(e)}"
            self.logger.error(error_msg)
            return PluginResult.error_result(error_msg)

    def initialize(self, config: Dict[str, Any]) -> PluginResult:
        """Initialize plugin with configuration."""
        self.logger.info("Initializing Yubikey HSM plugin")

        # Check if yubikey-manager is available
        if not self._check_ykman_available():
            return PluginResult.error_result(
                "yubikey-manager library not available. "
                "Install with: pip install yubikey-manager"
            )

        return PluginResult.success_result("Yubikey HSM plugin initialized")
