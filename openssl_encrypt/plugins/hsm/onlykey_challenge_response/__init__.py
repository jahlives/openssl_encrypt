#!/usr/bin/env python3
"""
OnlyKey Challenge-Response HSM Plugin

This plugin implements hardware-bound key derivation using OnlyKey's
HMAC-SHA1 Challenge-Response mode. OnlyKey speaks the same HMAC-SHA1
wire protocol as YubiKey — only the USB VID/PID differs
(0x1d50:0x60fc vs Yubico's 0x1050).

Security Model:
- Salt from encryption is used as Challenge to the OnlyKey
- OnlyKey's HMAC-SHA1 Response is normalised into the hsm_pepper (HKDF-SHA256
  with a domain-separation label, gitlab#324; files written before that scheme
  carry the raw response and keep decrypting)
- With several OnlyKeys connected the plugin refuses rather than guessing
  (the OTP protocol exposes no serial to bind to)
- Pepper is combined with password+salt in key derivation
- Pepper is NEVER stored - requires OnlyKey present for decryption

Cross-Device Compatibility:
- A single 20-byte HMAC-SHA1 secret loaded identically on a YubiKey and an
  OnlyKey will produce identical responses for identical challenges, since
  HMAC-SHA1 is fully specified by RFC 2104. This allows users to encrypt
  with one device and decrypt with another in the same fleet.

Requirements:
- OnlyKey device with HMAC-SHA1 challenge-response configured
  (configure via the official OnlyKey App on slot 1 or 2)
- yubikit (Python — transitively from yubikey-manager) for the OTP
  protocol; OnlyKey speaks the same protocol over its own USB VID/PID
- hidapi (transitively present via yubikit)

Usage:
    encrypt --hsm onlykey file.txt file.enc
    encrypt --hsm onlykey --hsm-slot 1 file.txt file.enc
"""

import logging
import sys
from typing import Any, Iterable, List, Optional, Set, Tuple

from ....modules.hsm_cr_pepper import (
    normalise_cr_pepper,
    requested_derivation,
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

# Error classes of a challenge-response attempt; auto-detect branches on these
# (not on message text, gitlab#324): only a REJECTED slot means "try the next".
CR_REASON_LOCKED = "locked"
CR_REASON_REJECTED = "rejected"
CR_REASON_DEVICE = "device"
CR_REASON_FAILED = "failed"


def _cr_error(message: str, reason: str) -> RuntimeError:
    """Build the RuntimeError for a failed challenge-response, tagged with its class.

    Args:
        message: User-facing message (never contains key material).
        reason: One of the ``CR_REASON_*`` constants.

    Returns:
        A ``RuntimeError`` whose ``reason`` attribute carries the class.
    """
    error = RuntimeError(message)
    error.reason = reason
    return error


class OnlykeyHSMPlugin(HSMPlugin):
    """
    OnlyKey Challenge-Response HSM plugin for hardware-bound key derivation.

    Mirrors YubikeyHSMPlugin's behavior but enumerates OnlyKey USB devices
    (VID/PID 0x1d50:0x60fc) and reuses the YubiKey HMAC-SHA1 wire protocol.
    """

    # OnlyKey USB identifiers (https://docs.crp.to / hardware spec)
    ONLYKEY_VID = 0x1D50
    ONLYKEY_PID = 0x60FC

    # OnlyKey supports 12 challenge-response slots (vs YubiKey's 2)
    MIN_SLOT = 1
    MAX_SLOT = 12

    def __init__(self):
        super().__init__(
            plugin_id="onlykey_hsm",
            name="OnlyKey Challenge-Response HSM",
            version="1.0.0",
        )
        self._libs_available = None
        self._cached_slot = None

    def _check_libs_available(self) -> bool:
        """
        Memoized probe: are the underlying HID + yubikit libraries importable?

        OnlyKey reuses YubiKey's HMAC-SHA1 wire protocol, so we depend on the
        same yubikit OTP machinery the YubikeyHSMPlugin uses. The actual HID
        device enumeration is done via ykman's per-platform HID helpers
        because we need raw access to non-Yubico VID/PID devices.
        """
        if self._libs_available is None:
            try:
                import yubikit.core.otp  # noqa: F401
                import yubikit.yubiotp  # noqa: F401

                self._libs_available = True
            except ImportError:
                self._libs_available = False
        return self._libs_available

    def get_required_capabilities(self) -> Set[PluginCapability]:
        """OnlyKey HSM requires no file system capabilities."""
        return {PluginCapability.ACCESS_CONFIG, PluginCapability.WRITE_LOGS}

    def get_description(self) -> str:
        return (
            "Hardware-bound key derivation using OnlyKey HMAC-SHA1 "
            "Challenge-Response. Provides cross-device-compatible hardware "
            "pepper derivation in the same fleet as YubiKey devices loaded "
            "with the same 20-byte secret."
        )

    def _enumerate_hidraw(self) -> Iterable[Tuple[str, int, int]]:
        """
        Yield (path, vid, pid) for every HID device on the current platform.

        Reuses ykman's per-platform HID enumeration primitives so we benefit
        from its existing handling of permissions, raw device parsing, and
        path conventions across Linux / macOS / Windows / FreeBSD.

        OnlyKey-specific filtering is done by the caller (_list_onlykey_devices).
        """
        platform = sys.platform
        if platform == "linux":
            import glob

            from ykman.hid.linux import get_info

            for hidraw in glob.glob("/dev/hidraw*"):
                try:
                    with open(hidraw, "rb") as f:
                        _bustype, vid, pid = get_info(f)
                    yield hidraw, vid, pid
                except Exception:
                    continue
        elif platform == "darwin":
            from ykman.hid.macos import list_paths  # type: ignore

            for path, vid, pid in list_paths():
                yield path, vid, pid
        elif platform == "win32":
            from ykman.hid.windows import list_paths  # type: ignore

            for path, vid, pid in list_paths():
                yield path, vid, pid
        elif platform.startswith("freebsd"):
            from ykman.hid.freebsd import list_paths  # type: ignore

            for path, vid, pid in list_paths():
                yield path, vid, pid
        else:
            raise NotImplementedError(
                f"OnlyKey HID enumeration not implemented on platform {platform!r}"
            )

    def _make_otp_device(self, path: str, pid: int):
        """
        Construct an OtpYubiKeyDevice for a given HID path.

        OnlyKey speaks the YubiKey HMAC-SHA1 wire protocol, so we reuse
        ykman's OtpYubiKeyDevice + HidrawConnection (Linux) / equivalent
        on other platforms.

        OtpYubiKeyDevice coerces its pid argument through yubikit's PID
        IntEnum, which only contains Yubico product IDs — the OnlyKey's
        real PID (0x60FC) raises ValueError. We therefore masquerade as an
        OTP-only YubiKey Standard (PID.YKS_OTP): yubikit uses the PID only
        for USB interface bookkeeping (the OTP protocol version is read
        from device status), and the OTP-only PID also makes ykman skip
        its reclaim serial-probe, which OnlyKey does not implement.

        Args:
            path: HID device path (e.g. /dev/hidrawN on Linux).
            pid: Real USB product id of the device (unused for device
                construction, see masquerade note above).
        """
        from yubikit.core import PID

        masquerade_pid = PID.YKS_OTP

        platform = sys.platform
        if platform == "linux":
            from ykman.hid.base import OtpYubiKeyDevice
            from ykman.hid.linux import HidrawConnection

            return OtpYubiKeyDevice(path, masquerade_pid, HidrawConnection)
        elif platform == "darwin":
            from ykman.hid.base import OtpYubiKeyDevice
            from ykman.hid.macos import MacHidOtpConnection  # type: ignore

            return OtpYubiKeyDevice(path, masquerade_pid, MacHidOtpConnection)
        elif platform == "win32":
            from ykman.hid.base import OtpYubiKeyDevice
            from ykman.hid.windows import WinHidOtpConnection  # type: ignore

            return OtpYubiKeyDevice(path, masquerade_pid, WinHidOtpConnection)
        elif platform.startswith("freebsd"):
            from ykman.hid.base import OtpYubiKeyDevice
            from ykman.hid.freebsd import FreeBsdHidOtpConnection  # type: ignore

            return OtpYubiKeyDevice(path, masquerade_pid, FreeBsdHidOtpConnection)
        else:
            raise NotImplementedError(
                f"OnlyKey HID device construction not implemented on platform {platform!r}"
            )

    def _list_onlykey_devices(self) -> List:
        """Return list of OnlyKey OtpYubiKeyDevice handles currently attached."""
        devices = []
        for path, vid, pid in self._enumerate_hidraw():
            if vid == self.ONLYKEY_VID and pid == self.ONLYKEY_PID:
                devices.append(self._make_otp_device(path, pid))
        return devices

    def _select_device(self) -> Any:
        """Pick the OnlyKey to challenge (gitlab#324).

        OnlyKey exposes no serial over the YubiKey OTP protocol, so there is
        nothing to bind a file to: exactly one connected device is required
        and several are refused instead of silently using the first.

        Returns:
            The single connected OnlyKey device handle.

        Raises:
            RuntimeError: No OnlyKey, or more than one.
        """
        entries = [(device, None) for device in self._list_onlykey_devices()]
        device, _ = select_bound_device(entries, None, "OnlyKey")
        return device

    def _find_challenge_response_slot(self, device: Any = None):
        """
        Auto-detect which OnlyKey slot has Challenge-Response configured.

        Iterates slots MIN_SLOT..MAX_SLOT and probes each with a test
        challenge. The first slot that responds (or that times out waiting
        for the device button — which proves the slot IS configured for CR
        but requires user interaction) is returned. If no slot responds,
        returns None.

        Args:
            device: The OnlyKey to probe; selected via ``_select_device``
                when omitted (refusing an ambiguous multi-device setup).

        Returns:
            Slot number (1..12) or None if no CR-configured slot found.
        """
        try:
            from yubikit.core.otp import OtpConnection
            from yubikit.yubiotp import YubiOtpSession
        except ImportError:
            return None

        if device is None:
            try:
                device = self._select_device()
            except RuntimeError as e:
                logger.error(str(e))
                return None
            except Exception as e:
                logger.error(f"Error enumerating OnlyKey devices: {e}")
                return None

        test_challenge = b"\x00" * 16

        try:
            with device.open_connection(OtpConnection) as conn:
                session = YubiOtpSession(conn)
                for slot in range(self.MIN_SLOT, self.MAX_SLOT + 1):
                    try:
                        session.calculate_hmac_sha1(slot, test_challenge)
                        logger.info(f"Challenge-Response found on slot {slot}")
                        return slot
                    except Exception as e:
                        error_msg = str(e).lower()
                        # A timeout / "press button" error means the slot IS
                        # configured for CR (user just hasn't approved yet).
                        if (
                            "timeout" in error_msg
                            or "touch" in error_msg
                            or "button" in error_msg
                            or "press" in error_msg
                        ):
                            logger.info(
                                f"Challenge-Response found on slot {slot} "
                                f"(requires button press)"
                            )
                            return slot
                        logger.debug(f"Slot {slot} not configured for CR: {e}")
                        continue
        except Exception as e:
            logger.error(f"Error probing OnlyKey slots: {e}")
            return None

        return None

    def _calculate_challenge_response(
        self, challenge: bytes, slot: int, device: Any = None
    ) -> bytes:
        """
        Perform HMAC-SHA1 Challenge-Response against the connected OnlyKey.

        OnlyKey uses the YubiKey HMAC-SHA1 wire protocol, so we wrap an
        OnlyKey HID device with yubikit's YubiOtpSession and call
        calculate_hmac_sha1. The response is the 20-byte HMAC-SHA1(secret,
        challenge), where `secret` is the 20-byte chalresp key the user has
        loaded into the device's chosen slot via the OnlyKey App.

        Args:
            challenge: bytes to feed as HMAC input (typically the encryption salt)
            slot: OnlyKey chalresp slot (1..12)
            device: The OnlyKey to challenge; selected via ``_select_device``
                when omitted (refusing an ambiguous multi-device setup).

        Returns:
            20-byte HMAC-SHA1 response (see ``get_hsm_pepper`` for the
            normalisation into the pepper)

        Raises:
            RuntimeError: if no device attached, device not responsive, etc.
        """
        try:
            from yubikit.core.otp import OtpConnection
            from yubikit.yubiotp import YubiOtpSession
        except ImportError as e:
            raise RuntimeError(
                f"yubikit not installed: {e}. " f"Install with: pip install yubikey-manager"
            ) from e

        if device is None:
            try:
                device = self._select_device()
            except RuntimeError as e:
                raise _cr_error(str(e), CR_REASON_DEVICE) from e

        try:
            with device.open_connection(OtpConnection) as conn:
                session = YubiOtpSession(conn)
                logger.info(f"Performing OnlyKey Challenge-Response on slot {slot}")
                response = session.calculate_hmac_sha1(slot, challenge)
                logger.info(
                    f"OnlyKey Challenge-Response successful: "
                    f"challenge={len(challenge)} bytes, "
                    f"response={len(response)} bytes"
                )
                return response
        except Exception as e:
            error_text = str(e).lower()
            if "locked" in error_text:
                raise _cr_error(
                    "OnlyKey is locked. Enter your PIN on the OnlyKey "
                    "buttons to unlock it, then retry.",
                    CR_REASON_LOCKED,
                ) from e
            if "no data" in error_text:
                # CommandRejectedError('No data'): the device returned to
                # idle without computing a response and without requesting
                # a button press — it actively declined the challenge.
                raise _cr_error(
                    f"OnlyKey rejected the challenge on slot {slot}. Common causes: "
                    f"the slot has no HMAC-SHA1 secret loaded, or the slot is set to "
                    f"'challenge code' mode in the OnlyKey App — only button-press "
                    f"(or no user presence) mode works over the YubiKey wire "
                    f"protocol. Load the secret or switch the slot mode, then retry.",
                    CR_REASON_REJECTED,
                ) from e
            raise _cr_error(f"OnlyKey Challenge-Response failed: {e}", CR_REASON_FAILED) from e

    def _autodetect_challenge_response(self, salt: bytes):
        """Auto-detect the CR slot by performing the *real* challenge-response.

        Iterates slots ``MIN_SLOT..MAX_SLOT`` and performs one real
        challenge-response per slot, returning ``(slot, response)`` for the
        first slot that answers. This replaces the older probe-then-call
        approach: that performed two challenge-responses (an all-zeros probe via
        ``_find_challenge_response_slot`` plus the real call), which on
        button-press OnlyKey slots needs two presses — the second was rejected
        ("No data"), so auto-detect failed on a slot that works fine when
        addressed explicitly with ``--hsm-slot``.

        A clean rejection on a slot (no CR secret) means "try the next slot". A
        locked device, a slot that is configured but awaiting a button press
        (timeout), or a device-level refusal (no OnlyKey / several connected,
        gitlab#324) is surfaced immediately — scanning further would not help
        and would burn through user interactions.

        Args:
            salt: 16-byte challenge (the encryption salt)

        Returns:
            Tuple of (slot number, 20-byte HMAC-SHA1 response)

        Raises:
            RuntimeError: if no slot answers, the device is locked, or a
                configured slot is awaiting a button press.
        """
        last_error = None
        for slot in range(self.MIN_SLOT, self.MAX_SLOT + 1):
            try:
                response = self._calculate_challenge_response(salt, slot)
                logger.info(f"Auto-detected OnlyKey Challenge-Response on slot {slot}")
                return slot, response
            except RuntimeError as e:
                # Only a rejected slot means "try the next one". Locked,
                # awaiting a button press (timeout), a device-level refusal or
                # any other failure is surfaced immediately. The class comes
                # from the error's ``reason`` tag; an untagged error (raised
                # elsewhere) is classified by its message as a fallback.
                reason = getattr(e, "reason", None)
                if reason is None:
                    msg = str(e).lower()
                    reason = (
                        CR_REASON_REJECTED
                        if ("no data" in msg or "rejected the challenge" in msg)
                        else CR_REASON_FAILED
                    )
                if reason != CR_REASON_REJECTED:
                    raise
                last_error = e
                logger.debug(f"OnlyKey slot {slot} did not answer: {e}")
                continue
        raise RuntimeError(
            "No OnlyKey slot answered the Challenge-Response. Configure CR on a "
            "slot (1..12) with the OnlyKey App in button-press mode, or pass "
            "--hsm-slot. Last error: " + (str(last_error) if last_error else "none")
        )

    def get_hsm_pepper(self, salt: bytes, context: PluginSecurityContext) -> PluginResult:
        """
        Derive HSM pepper from salt using OnlyKey Challenge-Response.

        ``context.config`` may carry ``slot`` (1..12) and ``pepper_derivation``
        (``"hkdf-sha256-v1"`` for new files, absent/``"raw"`` for files written
        before gitlab#324). A ``device_serial`` cannot be matched (OnlyKey
        exposes none), so exactly one connected device is required.

        Args:
            salt: The encryption salt (16 bytes) to use as challenge
            context: Security context with optional slot / binding configuration

        Returns:
            PluginResult with hsm_pepper in data['hsm_pepper'], plus
            data['slot'], data['pepper_derivation'] and data['device_serial']
            (always ``None`` for OnlyKey)
        """
        try:
            if not self._check_libs_available():
                return PluginResult.error_result(
                    "yubikit library not installed. " "Install with: pip install yubikey-manager"
                )

            # Validate salt
            if not salt or len(salt) != 16:
                actual = len(salt) if salt else 0
                return PluginResult.error_result(
                    f"Invalid salt length: expected 16 bytes, got {actual}"
                )

            # Binding requested by the caller (gitlab#324). Both values come from
            # file metadata on decrypt: fail closed on anything unexpected.
            try:
                derivation = requested_derivation(context.config)
                requested_serial(context.config)  # validated; cannot be matched
            except ValueError as e:
                return PluginResult.error_result(str(e))

            # Determine slot (manual or auto-detect) and perform the
            # Challenge-Response. Each path performs exactly ONE real
            # challenge-response for the chosen slot — never a separate probe
            # followed by a second call, which on button-press OnlyKey slots
            # would require two presses and get the second one rejected.
            slot = context.config.get("slot")

            if slot:
                # Manual slot specified — validate against OnlyKey range
                if slot < self.MIN_SLOT or slot > self.MAX_SLOT:
                    return PluginResult.error_result(
                        f"Invalid OnlyKey slot: {slot}. "
                        f"Must be {self.MIN_SLOT}..{self.MAX_SLOT}."
                    )
                logger.info(f"Using manually specified OnlyKey slot {slot}")
                response = self._calculate_challenge_response(salt, slot)
            elif self._cached_slot:
                slot = self._cached_slot
                logger.info(f"Using cached OnlyKey slot {slot}")
                response = self._calculate_challenge_response(salt, slot)
            else:
                logger.info("Auto-detecting OnlyKey Challenge-Response slot")
                slot, response = self._autodetect_challenge_response(salt)
                self._cached_slot = slot
                logger.info(f"Auto-detected OnlyKey slot {slot}")

            # Normalise the 20-byte HMAC-SHA1 response into the pepper (gitlab#324)
            pepper = normalise_cr_pepper(response, salt, derivation)

            return PluginResult.success_result(
                f"OnlyKey Challenge-Response successful (slot {slot})",
                data={
                    "hsm_pepper": pepper,
                    "slot": slot,
                    "pepper_derivation": derivation,
                    "device_serial": None,
                },
            )

        except Exception as e:
            error_msg = f"OnlyKey HSM plugin error: {e}"
            logger.error(error_msg)
            return PluginResult.error_result(error_msg)
