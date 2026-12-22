#!/usr/bin/env python3
"""
USB Drive Encryption and Portable Installation Module

Creates encrypted, self-contained USB drives with OpenSSL Encrypt portable
installations, featuring auto-run capabilities and secure workspaces.

This module provides air-gapped portable security for scenarios where
network connectivity is not available or desired.

Security Features:
- Sealed AES-256-GCM workspace vault (explicit seal/unlock; loose files in the
  workspace are NOT encrypted until sealed -- there is no transparent/automatic
  workspace encryption, and removal of unlocked plaintext is a plain delete, not
  a secure wipe, which is unreliable on wear-levelled flash media)
- Tamper detection and integrity verification
- Isolated portable environment
- Pre-loaded encrypted keystores
"""

import base64
import contextlib
import errno
import hashlib
import hmac
import json
import logging
import os
import platform
import secrets
import shutil
import stat
import tempfile
import time
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from ...modules.crypt_utils import prompt_password
from ..crypt_utils import eprint, password_to_bytes, sanitize_for_display

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False

# Import secure memory functions
try:
    from ..crypt_errors import KeystoreError
    from ..secure_memory import SecureBytes, secure_memzero
except ImportError:
    # Fallback for standalone testing
    from openssl_encrypt.modules.crypt_errors import KeystoreError
    from openssl_encrypt.modules.secure_memory import SecureBytes, secure_memzero

# Set up module logger
logger = logging.getLogger(__name__)

# fsync() answers of a file system that has no such operation (gitlab#396);
# every other error is a failed write.
#
# gitlab#398: these answers mean that the file system did not CONFIRM the
# write-out, not that it failed. The write goes on, the user is told once per
# run (_durability_unconfirmed), and the caller learns that the file is not
# confirmed to be on the medium - a seal then keeps the loose files:
#  * EINVAL / ENOSYS / ENOTSUP / EOPNOTSUPP: no such operation here;
#  * EBADF: a descriptor that cannot be synced. On Windows os.fsync() is the
#    C runtime's _commit(), which answers EBADF for EVERY failure of
#    FlushFileBuffers - an unsupported flush and a failed one look the same
#    there.
# EPERM and EACCES are NOT among them: network file systems (NFS, SMB) report
# a write-back that the server refused with exactly these, so they are a
# failed write like EIO or ENOSPC.
_FSYNC_UNSUPPORTED_ERRNOS = frozenset(
    code
    for code in (
        errno.EINVAL,
        errno.EBADF,
        errno.ENOSYS,
        getattr(errno, "ENOTSUP", None),
        getattr(errno, "EOPNOTSUPP", None),
    )
    if code is not None
)

_durability_warning_given = False


def _durability_unconfirmed(error: OSError) -> None:
    """Say once per run that the drive did not confirm a write-out (gitlab#398).

    Args:
        error: What ``os.fsync`` raised. Only its error code is reported.
    """
    global _durability_warning_given
    if _durability_warning_given:
        return
    _durability_warning_given = True
    code = errno.errorcode.get(error.errno, str(error.errno))
    message = (
        "WARNING: the drive's file system did not confirm that the data was written "
        f"out (fsync: {code}). The files were written, but they may not be on the "
        "medium yet: eject / unmount the drive safely before you remove it."
    )
    logger.warning(message)
    try:
        eprint(message)
    except Exception:  # nosec B110
        pass  # (stderr is gone: the log line above has to do)


class _ViewSource:
    """The ``fileobj`` of ``tarfile.addfile`` over a part of a buffer, without a copy.

    gitlab#398: ``extractfile()`` hands the cleartext of a carried vault
    member out in ``bytes`` chunks that nothing can wipe. This reads straight
    from the (wiped) buffer the old vault was decrypted into.
    """

    def __init__(self, view: memoryview, start: int, size: int) -> None:
        self._view = view
        self._position = start
        self._end = start + size

    def read(self, count: int) -> memoryview:
        """The next ``count`` bytes (fewer at the end) as a view."""
        stop = min(self._end, self._position + max(0, count))
        chunk = self._view[self._position : stop]
        self._position = stop
        return chunk


class _WipedSource:
    """The ``fileobj`` of ``tarfile.addfile`` over an unbuffered file (gitlab#398).

    Every chunk is read into one scratch buffer - which :meth:`wipe` zeroes -
    and hashed on the way, so the caller can tell whether a second read of the
    file gives the same bytes.
    """

    _STEP = 64 * 1024

    def __init__(self, raw) -> None:
        self._raw = raw
        self._scratch = bytearray(self._STEP)
        self.digest = hashlib.sha256()

    def read(self, count: int) -> memoryview:
        """The next ``count`` bytes (fewer at the end of the file) as a view."""
        count = max(0, count)
        if count > len(self._scratch):
            self.wipe()
            self._scratch = bytearray(count)
        view = memoryview(self._scratch)[:count]
        filled = 0
        while filled < count:
            got = self._raw.readinto(view[filled:])
            if not got:
                break
            filled += got
        chunk = view[:filled]
        self.digest.update(chunk)
        return chunk

    def digest_of_the_rest(self) -> bytes:
        """SHA-256 of what the file holds from its current position on."""
        again = hashlib.sha256()
        while True:
            chunk = self.read(len(self._scratch))
            if not len(chunk):
                break
            again.update(chunk)
        return again.digest()

    def wipe(self) -> None:
        """Zero the scratch buffer."""
        self._scratch[:] = bytes(len(self._scratch))


# The KDF a new drive gets when the user names no rounds at all.
#
# Without this, a plain `create-usb --usb-path X` built an empty dict, passed
# hash_config=None, and derived with PBKDF2-HMAC-SHA256 at 100 000 iterations
# -- what crypt_cli's own comment calls "below the OWASP floor" -- to protect
# an encrypted keystore and integrity manifest on removable media, the
# highest offline-exposure artifact this tool writes (gitlab#205).
#
# Expressed as hash ROUNDS rather than a raised PBKDF2 count on purpose. The
# fallback's iteration count is recorded nowhere a verifier can read: the
# drive's security_profile lives inside .integrity, which is encrypted with
# the key derived from that profile, and verify_usb_integrity always builds a
# STANDARD creator. Raising it would derive a different key, fail to decrypt
# .integrity, and report a good drive as TAMPERED. Rounds, by contrast, are
# stored in hash_config.json and .integrity and read back on verify, so a new
# drive carries its own parameters and the no-config path stays untouched for
# drives already in existence.
_DEFAULT_USB_HASH_ROUNDS = 600_000


# gitlab#419 (review): the default is scaled by the security profile, so that no
# profile derives the drive key with less work than the PBKDF2 fallback it
# replaces did (100 000 / 500 000 / 1 000 000 iterations).
_DEFAULT_USB_HASH_ROUNDS_BY_PROFILE = {
    "standard": _DEFAULT_USB_HASH_ROUNDS,
    "high-security": 1_500_000,
    "paranoid": 3_000_000,
}


def default_usb_hash_config(security_profile=None) -> Dict[str, int]:
    """The hash config a create-usb with no explicit rounds should record.

    Args:
        security_profile: The drive's security profile (its value or the
            enum member); None or an unknown value means "standard".

    Returns:
        Dict[str, int]: The hash rounds to record for a new drive.
    """
    name = getattr(security_profile, "value", security_profile)
    rounds = _DEFAULT_USB_HASH_ROUNDS_BY_PROFILE.get(str(name), _DEFAULT_USB_HASH_ROUNDS)
    return {"sha512": rounds}


class USBCreationError(KeystoreError):
    """USB drive creation specific errors"""

    pass


class DriveDataUnopenedError(USBCreationError):
    """Data an earlier installation left on the drive does not open (gitlab#419).

    Raised before anything on the drive is replaced, when the kept
    ``config/keystore.encrypted`` or the old ``data/workspace.vault`` does not
    authenticate under the key of this run.
    """


_PORTABLE_DIR_NAME = "openssl_encrypt_portable"


class USBSecurityProfile(Enum):
    """Security profiles for USB drives"""

    STANDARD = "standard"
    HIGH_SECURITY = "high-security"
    PARANOID = "paranoid"


def drive_keeps_a_keystore(usb_path, keystore_path=None) -> bool:
    """Whether ``create-usb`` on this drive would keep an earlier ``keystore.encrypted``.

    In that case the master password is the one that file was sealed with: it
    opens existing data and is not a new password (gitlab#351). A kept
    keystore that does not open with the password stops the creation, so a
    planted file cannot be used to get a weak password accepted.

    Args:
        usb_path: The drive (the directory the installation goes into).
        keystore_path: The keystore this run includes, if any; an existing
            one replaces the keystore on the drive.

    Returns:
        True when ``config/keystore.encrypted`` is on the drive and this run
        does not replace it.
    """
    if keystore_path and os.path.exists(keystore_path):
        return False
    kept = Path(usb_path) / _PORTABLE_DIR_NAME / USBDriveCreator.CONFIG_DIR / "keystore.encrypted"
    return os.path.lexists(kept)


class USBDriveCreator:
    """
    USB Drive Encryption and Portable Installation System

    Creates self-contained, encrypted USB drives with OpenSSL Encrypt
    portable installations and secure workspaces.
    """

    # USB Drive configuration
    PORTABLE_DIR = _PORTABLE_DIR_NAME
    CONFIG_DIR = "config"
    DATA_DIR = "data"
    LOGS_DIR = "logs"
    VAULT_FILENAME = "workspace.vault"  # AES-256-GCM sealed workspace (gitlab#263)
    UNLOCKED_DIR = "unlocked"  # where 'unlock' extracts the vault, relative to data/

    # Security constants
    SALT_LENGTH = 32
    KEY_LENGTH = 32  # 256-bit AES key
    NONCE_LENGTH = 12  # GCM nonce
    TAG_LENGTH = 16  # GCM authentication tag

    # Integrity constants
    INTEGRITY_FILE = ".integrity"
    LIBRARY_DIR = "openssl_encrypt_lib"  # the bundled copy of this package
    SALT_FILE = "salt.bin"  # per-drive KDF salt (plaintext; salts are not secret)
    # gitlab#398: the salt an existing vault was sealed under, kept next to
    # the new one while a re-creation replaces the pair; removed once the new
    # vault is in place.
    PREVIOUS_SALT_FILE = "salt.bin.previous"
    # gitlab#391: the tool writes SALT_LENGTH bytes; anything much larger at
    # that name is not a salt, and the read must not be unbounded.
    _MAX_SALT_BYTES = 4096
    _DRIVE_READ_STEP = 1024 * 1024  # chunk size of _read_drive_file
    # gitlab#398: a vault is ONE AES-256-GCM message, and the library seals at
    # most 2**31 - 1 bytes in one message ("Data or associated data too long").
    # No release can have written a larger vault, so a larger file at the
    # vault's name is not one - it is not read into memory - and a workspace
    # that would need more is refused before it is read.
    _MAX_VAULT_CLEARTEXT_BYTES = 2**31 - 1
    _MAX_VAULT_BYTES = NONCE_LENGTH + _MAX_VAULT_CLEARTEXT_BYTES + TAG_LENGTH
    # gitlab#398: a seal holds one open directory per level, and the clean-up
    # after it visits every entry. Both are bounded; neither recurses.
    _MAX_WORKSPACE_DEPTH = 256
    _MAX_WORKSPACE_ENTRIES = 1_000_000
    VERSION = "1.0"

    # Integrity manifest scan version (gitlab#132 F13). v2 manifests additionally
    # detect ADDED executable-type files and tampered/added root-level autorun.*
    # that were not present at creation. v1 manifests (drives created before this
    # fix) carry no such flag and are verified exactly as before — only listed
    # files are checked — so existing drives keep working (backward compatible).
    INTEGRITY_SCAN_VERSION = 2
    # v2 integrity is an ALLOWLIST, not an extension denylist: every file in the
    # tool tree is recorded at creation, and verification flags ANY file present
    # afterward that is not in that record — so a planted .dll/.so/.pyd/.exe or
    # any other payload dropped into the tool tree is caught, not just a fixed set
    # of extensions (gitlab#132 F13). The genuinely user-mutable subtrees below —
    # the encrypt/decrypt workspace and logs — are excluded so ordinary use
    # (encrypting files onto the drive) does not trip verification.
    #   (values compared against the FIRST path component under portable_root)
    _INTEGRITY_MUTABLE_SUBDIRS = ("data", "logs")  # == DATA_DIR, LOGS_DIR
    #: gitlab#418: where decrypted data is written below DATA_DIR (unlock, and
    #: the drive script's ``decrypt -o <relative>``); verify-usb flags a link there.
    _WORKSPACE_OUTPUT_DIRS = ("unlocked", "decrypted")
    #: File names the hash manifest covers (matched below the whole installation,
    #: the user's workspace included).
    _HASH_MANIFEST_PATTERNS = ("*.py", "*.exe", "openssl_encrypt", "*.sh", "*.bat", "*.conf")
    # Artifacts legitimately not in the manifest: the manifest itself, and files
    # written after it (the cryptographic hash manifest + its instructions).
    _INTEGRITY_EXCLUDED_NAMES = (".integrity", "hash_manifest.enc", "VERIFY_INTEGRITY.md")
    # Root-level auto-run files (they live at the USB root, above the portable
    # directory, and are executed by the OS on insert — so they must be integrity
    # protected and any unexpected one must be flagged).
    _ROOT_AUTORUN_NAMES = ("autorun.inf", "autorun.sh", ".autorun")

    # Legacy fixed salt used by pre-fix drives. Retained ONLY so that USB drives
    # created before per-drive salts were introduced remain decryptable/verifiable.
    # New drives MUST use a random per-drive salt (see _load_or_create_salt).
    _LEGACY_FIXED_SALT = b"openssl_encrypt_usb_v1.0_salt_2024"

    def __init__(self, security_profile: USBSecurityProfile = USBSecurityProfile.STANDARD):
        """
        Initialize USB Drive Creator

        Args:
            security_profile: Security level for the USB drive
        """
        if not CRYPTO_AVAILABLE:
            raise USBCreationError("Cryptography dependencies not available")

        self.security_profile = security_profile
        self.temp_files = []  # Track temp files for cleanup

        logger.debug(
            f"USB Drive Creator initialized with security profile: {security_profile.value}"
        )

    def create_portable_usb(
        self,
        usb_path: Union[str, Path],
        password: str,
        executable_path: Optional[str] = None,
        keystore_path: Optional[str] = None,
        include_logs: bool = False,
        custom_config: Optional[Dict] = None,
        hash_config: Optional[Dict] = None,
        algorithm: str = "fernet",
        manifest_password: Optional[str] = None,
        manifest_security_profile: Optional[str] = None,
        manifest_hash_config: Optional[Dict] = None,
        force: bool = False,
        default_hash_config: bool = False,
    ) -> Dict[str, any]:
        """
        Create encrypted portable USB drive

        ``default_hash_config`` (gitlab#419): the caller did not choose
        ``hash_config`` but passed the default for a new drive. When data an
        earlier installation left on the drive does not open under it, the
        configuration that drive was created with is used instead (the one
        stored on it, or none - the PBKDF2 fallback of drives made without
        one), so re-running create-usb without options on an existing drive
        keeps working; the drive then keeps its key derivation.

        Args:
            usb_path: Path to USB drive root
            password: Master password for USB encryption
            executable_path: Path to OpenSSL Encrypt executable (optional)
            keystore_path: Path to keystore to include (optional)
            include_logs: Whether to enable logging on USB
            custom_config: Custom configuration overrides
            hash_config: Hash chaining configuration (same format as main CLI)

        Returns:
            Dictionary with creation results and metadata
        """
        try:
            usb_path = Path(usb_path)

            if not usb_path.exists():
                raise USBCreationError(f"USB path does not exist: {usb_path}")

            if not self._is_removable_drive(usb_path):
                logger.warning(f"Path {usb_path} may not be a removable drive")

            # Refuse to clobber a root autorun file the user already has
            # (gitlab#207). These are written unconditionally at the USB
            # ROOT, above the portable directory, so a mistyped --usb-path --
            # which only produced a log warning -- silently replaced them.
            if not force:
                # lexists: a dangling link at the name is something there too (gitlab#390)
                clashes = [
                    name for name in self._ROOT_AUTORUN_NAMES if os.path.lexists(usb_path / name)
                ]
                if clashes:
                    raise USBCreationError(
                        f"{usb_path} already contains {', '.join(clashes)}. "
                        "Creating a drive here would overwrite them. Re-run with "
                        "--yes if this is the drive you meant."
                    )

            # A supplied path that does not exist is a typo, not a choice
            # (gitlab#206). Both options used to take a silent else branch
            # that recorded `included: False`, and the CLI summary simply
            # omitted the line -- so the user believed their keystore was on
            # the drive. Checked up front, before anything is written.
            for option, candidate in (
                ("--executable-path", executable_path),
                ("--keystore-to-include", keystore_path),
            ):
                if candidate and not os.path.exists(candidate):
                    raise USBCreationError(f"{option} does not exist: {candidate}")
            # gitlab#418: a file the integrity check could only cover in part
            self._refuse_oversized_installation_file("--executable-path", executable_path)
            # ... and one already on the drive that the hash manifest reads in
            # full: refused here, not after the drive has been rewritten
            self._refuse_oversized_manifest_files(usb_path / self.PORTABLE_DIR)

            # gitlab#389: a KDF configuration the manifest encryption refuses
            # (gitlab#337 / gitlab#387) is refused HERE, before anything is
            # written - not after the whole drive exists. This is the gate
            # every caller passes; a CLI may refuse earlier with the same rule.
            from ..crypt_core import LATEST_STABLE_FORMAT_VERSION, _reject_unapplied_kdf_parameters

            for candidate_config in (hash_config, manifest_hash_config):
                try:
                    _reject_unapplied_kdf_parameters(
                        candidate_config, LATEST_STABLE_FORMAT_VERSION, None
                    )
                except ValueError as refusal:
                    raise USBCreationError(str(refusal)) from refusal
            # gitlab#399: the DRIVE key (not the manifest, which is encrypted
            # like a file) is derived from hash rounds only. A configuration
            # that asks for anything else, or to which no stage applies, would
            # give a key that is one SHA-256 of password and salt.
            self._refuse_unrun_drive_stages(hash_config)
            # ... and from here on the configuration IS what runs: used for
            # the key, stored on the drive, read back by the drive's script.
            hash_config = self._running_drive_stages(hash_config)

            # Create secure password key
            secure_password = SecureBytes(password_to_bytes(password))  # gitlab#360

            # Create directory structure
            portable_root = usb_path / self.PORTABLE_DIR
            config_dir = portable_root / self.CONFIG_DIR
            data_dir = portable_root / self.DATA_DIR

            # Create directories. gitlab#390: each must be a real directory -
            # a symbolic link planted under one of these names on the drive
            # would redirect everything written below it. All are claimed
            # before the first file is written.
            install_dirs = [portable_root, config_dir, data_dir]
            if include_logs:
                install_dirs.append(portable_root / self.LOGS_DIR)
            for dir_path in install_dirs + [portable_root / self.LIBRARY_DIR]:
                self._refuse_linked_directory(dir_path)
            for dir_path in install_dirs:
                self._claim_drive_directory(dir_path)
            # Names this run writes only AFTER the integrity scan below, which
            # refuses any symbolic link in the installation: a link planted
            # at one of them is removed (the link, never its target) instead
            # of failing the whole creation.
            for late_name in (self.INTEGRITY_FILE, "hash_manifest.enc", "VERIFY_INTEGRITY.md"):
                late_path = portable_root / late_name
                if late_path.is_symlink():
                    late_path.unlink()

            # Generate a unique per-drive KDF salt (defeats precomputation and
            # ensures two drives with the same password do not share a key), then
            # derive the encryption key from the password using hash chaining.
            # gitlab#395: on a drive that was created before, the salt file
            # is whatever sits there - also one somebody planted. A fresh
            # salt is drawn unless something sealed under the old one stays
            # on the drive AND opens with this password: config/
            # keystore.encrypted when this run brings no keystore to replace
            # it.
            # gitlab#396: all of this - and the new workspace vault, which
            # carries the files of an existing one over - is prepared BEFORE
            # the first file of the installation is replaced, so a refusal
            # (a kept keystore or an old vault that does not open, a loose
            # file that cannot be read) leaves the drive as it was. The salt
            # file is written right before the vault. (A keystore passed to
            # this run replaces the old keystore.encrypted earlier; its
            # source stays with the caller.)
            replaces_keystore = bool(keystore_path and os.path.exists(keystore_path))
            encryption_key = None
            key_derivation_kept = False
            try:
                salt, encryption_key, salt_is_new = self._creation_salt_and_key(
                    portable_root,
                    secure_password,
                    hash_config,
                    keep_keystore=not replaces_keystore,
                )
                carried_vault, vault_salt = self._carried_workspace_vault(
                    portable_root, secure_password, hash_config, encryption_key, salt_is_new
                )
            except DriveDataUnopenedError:
                if encryption_key is not None:
                    secure_memzero(encryption_key)
                    encryption_key = None
                if not default_hash_config:
                    raise
                # gitlab#419: the default of a NEW drive does not open what an
                # existing drive holds. Nothing has been replaced yet: go on
                # with the configuration this drive was created with. The
                # stored file is not authenticated, but the kept data has to
                # open under the key it gives - which is what is checked next.
                stored = self._read_hash_config_from_integrity(portable_root, password)
                if stored is None and os.path.lexists(
                    portable_root / self.CONFIG_DIR / "hash_config.json"
                ):
                    # a configuration file is there but was ignored (a link,
                    # oversized, invalid): not "a drive without one"
                    raise
                earlier = self._running_drive_stages(stored)
                if earlier == hash_config:
                    raise
                self._refuse_unrun_drive_stages(earlier)
                try:
                    salt, encryption_key, salt_is_new = self._creation_salt_and_key(
                        portable_root,
                        secure_password,
                        earlier,
                        keep_keystore=not replaces_keystore,
                    )
                    carried_vault, vault_salt = self._carried_workspace_vault(
                        portable_root, secure_password, earlier, encryption_key, salt_is_new
                    )
                except DriveDataUnopenedError as unopened_again:
                    if encryption_key is not None:
                        secure_memzero(encryption_key)
                        encryption_key = None
                    if earlier:
                        raise
                    # the PBKDF2 fallback works with the security profile of
                    # THIS run: say so, it is the one thing left to try
                    raise DriveDataUnopenedError(
                        f"{unopened_again} (Also tried: the PBKDF2 key derivation of drives "
                        f"without a stored configuration, with the "
                        f"'{self.security_profile.value}' security profile. If the drive was "
                        "created with another --security-profile, give that one.)"
                    ) from unopened_again
                except BaseException:
                    if encryption_key is not None:
                        secure_memzero(encryption_key)
                    raise
                hash_config = earlier
                key_derivation_kept = True
                _kept = (
                    "the key derivation it was created with"
                    if earlier
                    else "the PBKDF2 key derivation it was created with (no stored configuration)"
                )
                _note = (
                    "NOTE: this drive holds data of an earlier installation that opens only "
                    f"under {_kept}; the drive keeps it. To move the drive to the default of "
                    "new drives, save the workspace (crypt.py unlock), remove "
                    f"{self.DATA_DIR}/{self.VAULT_FILENAME} and config/keystore.encrypted from "
                    "the drive (or pass the keystore again), and run create-usb again."
                )
                logger.warning(_note)
                try:
                    eprint(_note)
                except Exception:  # nosec B110
                    pass  # (stderr is gone: the log line above has to do)
            had_vault = carried_vault is not None
            try:
                prepared_vault = self._build_workspace_vault(
                    data_dir,
                    encryption_key,
                    carried=carried_vault,
                    skip_top=self._WORKSPACE_NON_VAULT_NAMES,
                )
            finally:
                self._wipe_buffer(carried_vault)

            # Copy entire openssl_encrypt project for full CLI compatibility
            project_copy_info = self._copy_openssl_encrypt_project(portable_root)

            # Create portable configuration
            config = self._create_portable_config(custom_config, include_logs)
            config_path = config_dir / "portable.conf"

            self._write_drive_file(config_path, json.dumps(config, indent=2).encode("utf-8"))

            # Copy executable if provided
            executable_info = {}
            if executable_path and os.path.exists(executable_path):
                dest_exe = portable_root / "openssl_encrypt"
                if platform.system() == "Windows":
                    dest_exe = portable_root / "openssl_encrypt.exe"

                # Not copy2: it writes through a link planted at the name
                # (gitlab#390). The file is executable from creation.
                self._copy_to_drive(executable_path, dest_exe, mode=0o755)
                executable_info["included"] = True
                executable_info["path"] = str(dest_exe.relative_to(usb_path))
            else:
                executable_info["included"] = False
                executable_info["note"] = "Executable not provided or not found"

            # Create encrypted keystore if provided
            keystore_info = {}
            if keystore_path and os.path.exists(keystore_path):
                keystore_info = self._encrypt_keystore_to_usb(
                    keystore_path, config_dir / "keystore.encrypted", encryption_key
                )
            else:
                keystore_info["included"] = False

            # gitlab#395: the new salt reaches the drive together with what is
            # sealed under it (see above).
            # gitlab#396: the pair cannot be replaced in one step. If the
            # vault cannot be written (a full drive: it now also holds the
            # old vault's files) the old vault is still there - and gets its
            # salt back, without which it could never be opened again. Once
            # the new vault HAS replaced the old one the new salt must stay,
            # whatever is raised after that (an interrupt during the sync).
            salt_path = config_dir / self.SALT_FILE
            vault_path = data_dir / self.VAULT_FILENAME
            vault_blob, sealed_files = prepared_vault
            previous_path = config_dir / self.PREVIOUS_SALT_FILE
            previous_salt = None
            if salt_is_new:
                if had_vault:
                    # gitlab#398: the very bytes the old vault opened with
                    previous_salt = vault_salt
                else:
                    try:
                        previous_salt = self._read_drive_salt(salt_path)
                    except USBCreationError:
                        previous_salt = None  # no regular file: nothing was sealed under it
            vault_before = self._file_identity(vault_path)
            try:
                if salt_is_new:
                    # gitlab#398: salt and vault cannot be renamed in one
                    # step. A run cut off between the two (power, a pulled
                    # drive) would leave the old vault next to a new salt -
                    # so the old salt stays on the drive until the new vault
                    # is in place, and the next create-usb finds it there.
                    if had_vault:
                        # a drive without a usable salt file was sealed under
                        # the legacy fixed salt: that is what is kept then
                        usable = previous_salt is not None and len(previous_salt) >= 16
                        self._write_drive_file(
                            previous_path,
                            previous_salt if usable else self._LEGACY_FIXED_SALT,
                        )
                    pair_confirmed = self._write_drive_file(salt_path, salt) is True
                else:
                    pair_confirmed = True
                if self._commit_workspace_vault(vault_path, vault_blob) is not True:
                    pair_confirmed = False
            except BaseException:
                vault_after = self._file_identity(vault_path)
                vault_replaced = vault_after != vault_before
                if salt_is_new and vault_after is None and vault_before is not None:
                    # gitlab#397: the vault cannot be examined any more (the
                    # drive is gone?). The new salt is kept - writing the old
                    # one over a vault that was replaced would lose it - and
                    # the old one is put on record; a salt is not a secret.
                    logger.error(
                        "The workspace vault could not be examined after a failed write; "
                        "the new salt was kept. The previous salt of this drive was "
                        "(hex): %s",
                        (
                            "none - no regular salt file on the drive (the legacy fixed "
                            "salt, or an entry that was not read)"
                            if previous_salt is None
                            else previous_salt.hex()
                        ),
                    )
                if salt_is_new and not vault_replaced:
                    try:
                        if previous_salt is not None:
                            self._write_drive_file(salt_path, previous_salt)
                        else:
                            try:
                                os.unlink(salt_path)  # the drive had no salt file
                            except FileNotFoundError:
                                pass
                        self._remove_previous_salt(previous_path)
                    except OSError:
                        logger.error(
                            "The new workspace vault could not be written and the drive's "
                            "previous salt could not be restored."
                        )
                raise
            # the pair is in place: the kept copy has done its job (also one
            # left behind by an earlier run that was cut off) - once the drive
            # has CONFIRMED the pair (gitlab#398). Until then the old salt is
            # the only way back to the old vault should the new one not have
            # reached the medium.
            if pair_confirmed:
                self._remove_previous_salt(previous_path)
            elif os.path.lexists(previous_path):
                message = (
                    "WARNING: the drive did not confirm that the new salt and vault are on "
                    f"the medium; {self.CONFIG_DIR}/{self.PREVIOUS_SALT_FILE} (the drive's "
                    "previous salt, no secret) was kept. Eject / unmount the drive safely. "
                    "The copy is removed by the next create-usb whose write the drive "
                    "confirms."
                )
                logger.warning(message)
                eprint(message)

            # Create encrypted workspace with transparent encryption support
            workspace_info = self._create_encrypted_workspace(
                data_dir, encryption_key, sealed_files=sealed_files
            )

            # Create transparent encryption helper scripts
            self._create_transparent_encryption_helpers(portable_root, hash_config, algorithm)

            # Create auto-run files
            autorun_info = self._create_autorun_files(usb_path, portable_root)

            # Store hash_config in a separate metadata file if complex hashing is used
            if hash_config:
                self._store_hash_config_metadata(config_dir, hash_config)

            # Generate integrity file and cryptographic hash manifest. Pass
            # usb_path so the root-level autorun.* files (above portable_root)
            # are integrity-protected (gitlab#132 F13).
            integrity_info = self._create_integrity_file(
                portable_root, encryption_key, hash_config, usb_root=usb_path
            )
            manifest_info = self._create_hash_manifest(
                portable_root,
                password,
                hash_config,
                manifest_password,
                manifest_security_profile,
                manifest_hash_config,
                algorithm,
            )
            if not manifest_info.get("created"):
                # gitlab#389: same rule as the integrity file above. This used
                # to be `success: True` with only `manifest.created: False`,
                # which a script or a --json consumer could not tell from a
                # complete drive.
                raise USBCreationError(
                    "the drive was written, but its hash manifest could not be "
                    f"created: {manifest_info.get('error', 'unknown error')}. The "
                    "incomplete drive is still in place; fix the cause and run "
                    "create-usb again (with --yes, since the drive now contains "
                    "autorun files)"
                )

            # Clean up sensitive data
            secure_memzero(encryption_key)

            return {
                "success": True,
                # gitlab#419: True when an existing drive kept the key
                # derivation it was created with instead of the default
                "key_derivation_kept": key_derivation_kept,
                "key_derivation": (
                    {
                        name: rounds
                        for name, rounds in hash_config.items()
                        if isinstance(rounds, int) and not isinstance(rounds, bool)
                    }
                    if hash_config
                    else None
                ),
                "usb_path": str(usb_path),
                "portable_root": str(portable_root.relative_to(usb_path)),
                "security_profile": self.security_profile.value,
                "executable": executable_info,
                "keystore": keystore_info,
                "workspace": workspace_info,
                "autorun": autorun_info,
                "integrity": integrity_info,
                "manifest": manifest_info,
                "project_copy": project_copy_info,
                "created_at": time.time(),
            }

        except DriveDataUnopenedError as e:
            # Clean up on error; the kind of refusal stays visible to callers
            self._cleanup_temp_files()
            raise DriveDataUnopenedError(f"Failed to create portable USB: {e}") from e
        except Exception as e:
            # Clean up on error
            self._cleanup_temp_files()
            raise USBCreationError(f"Failed to create portable USB: {e}")

        finally:
            # Always clean up secure memory
            if "secure_password" in locals():
                secure_memzero(secure_password)
            if "encryption_key" in locals():
                secure_memzero(encryption_key)

    def verify_usb_integrity(
        self,
        usb_path: Union[str, Path],
        password: str,
        hash_config: Optional[Dict] = None,
    ) -> Dict[str, any]:
        """
        Verify USB drive integrity and tamper detection

        Args:
            usb_path: Path to USB drive root
            password: Master password for verification
            hash_config: Hash chaining configuration (same format as main CLI)

        Returns:
            Dictionary with verification results
        """
        try:
            usb_path = Path(usb_path)
            portable_root = usb_path / self.PORTABLE_DIR

            if not portable_root.exists():
                raise USBCreationError(f"Portable installation not found: {portable_root}")

            # First, try to read the hash_config from the integrity file if not provided
            if hash_config is None:
                try:
                    stored_hash_config = self._read_hash_config_from_integrity(
                        portable_root, password
                    )
                    if stored_hash_config:
                        hash_config = stored_hash_config
                        logger.debug("Successfully read hash_config from USB integrity file")
                except Exception as e:
                    logger.debug(f"Could not read hash_config from integrity file: {e}")
                    # Continue with None hash_config (will use PBKDF2 fallback)

            # Create secure password key
            secure_password = SecureBytes(password_to_bytes(password))  # gitlab#360
            encryption_key = None
            try:
                # Load this drive's salt (legacy fixed salt for pre-fix drives).
                salt = self._load_or_create_salt(portable_root, create=False)
                encryption_key = self._derive_encryption_key(
                    secure_password, hash_config, salt, opening=True
                )

                # Verify integrity file
                integrity_path = portable_root / self.INTEGRITY_FILE
                if not integrity_path.exists():
                    raise USBCreationError("Integrity file missing - USB may be tampered")

                return self._verify_integrity_file(portable_root, encryption_key, usb_root=usb_path)
            finally:
                # finally, not the success path only (gitlab#201): the common
                # outcome here is a wrong password or an actually tampered
                # drive, and both used to leave the key and password resident.
                if encryption_key is not None:
                    secure_memzero(encryption_key)
                secure_memzero(secure_password)

        except Exception as e:
            raise USBCreationError(f"USB verification failed: {e}")

    # Largest config/keystore.encrypted that is probed for "does it still open"
    # (gitlab#395); a larger one is simply not kept alive by reusing the salt.
    _MAX_KEPT_KEYSTORE_BYTES = 64 * 1024 * 1024

    def _creation_salt_and_key(
        self,
        portable_root: Path,
        password: SecureBytes,
        hash_config: Optional[Dict],
        keep_keystore: bool,
    ) -> Tuple[bytes, bytearray, bool]:
        """Choose the salt of a (re-)created drive and derive its key (gitlab#395).

        A fresh salt is the rule. The drive's existing salt is reused in one
        case only: ``config/keystore.encrypted`` of an earlier installation
        stays on the drive (``keep_keystore``) and authenticates under the key
        this password gives with that salt - then a fresh salt would make it
        unopenable. A kept keystore that does not open (another password,
        another configuration, or both files planted) stops the creation: a
        fresh salt would destroy the only copy of the salt it was sealed with.

        Nothing is written here; the caller writes a new salt when the files
        sealed under it are written.

        Args:
            portable_root: The installation directory on the drive.
            password: The master password.
            hash_config: The KDF configuration of this run.
            keep_keystore: False when this run writes its own keystore.encrypted.

        Returns:
            ``(salt, key, salt_is_new)``; the caller wipes ``key``.

        Raises:
            USBCreationError: ``config/salt.bin`` is a directory, or a kept
                ``config/keystore.encrypted`` does not open.
        """
        config_dir = portable_root / self.CONFIG_DIR
        salt_path = config_dir / self.SALT_FILE
        if os.path.isdir(salt_path) and not self._is_drive_link(salt_path):
            raise USBCreationError(
                f"{salt_path} on the drive is a directory; remove it and run create-usb again."
            )
        kept = config_dir / "keystore.encrypted"
        if keep_keystore and os.path.lexists(kept):
            # Drawing a fresh salt here would overwrite the only copy of the
            # salt that file was sealed with - it could never be opened again,
            # not even with its own password. So a kept keystore that does not
            # open stops the creation, before the salt file is touched.
            unopened = DriveDataUnopenedError(
                "config/keystore.encrypted from an earlier installation is on the drive "
                "and does not open with this password, this key-derivation configuration "
                "and the drive's salt. Creating the drive would make it unreadable for "
                "good. Pass the keystore to include it again (--keystore-to-include), or "
                "remove that file from the drive, and run create-usb again."
            )
            try:
                old_salt = self._read_drive_salt(salt_path)
                blob = self._read_drive_file(kept, self._MAX_KEPT_KEYSTORE_BYTES, "keystore")
            except USBCreationError as error:
                raise unopened from error
            tag_length = 16
            if (
                old_salt is None
                or len(old_salt) < 16
                or blob is None
                or len(blob) < self.NONCE_LENGTH + tag_length
            ):
                raise unopened
            old_key = self._derive_encryption_key(password, hash_config, old_salt)
            # The keystore is only authenticated, into a buffer that is wiped:
            # AESGCM.decrypt would hand back its content as immutable bytes.
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

            scratch = None
            try:
                body = blob[self.NONCE_LENGTH : -tag_length]
                scratch = bytearray(len(body) + 16)
                probe = Cipher(
                    algorithms.AES(old_key),
                    modes.GCM(blob[: self.NONCE_LENGTH], blob[-tag_length:]),
                ).decryptor()
                probe.update_into(body, scratch)
                probe.finalize()  # raises InvalidTag unless the file is genuine
            except BaseException as error:
                # every way out but success (also an interrupt or no memory
                # for the buffer): the key does not leave this function
                secure_memzero(old_key)
                if isinstance(error, Exception):
                    raise unopened from error
                raise
            finally:
                if scratch is not None:
                    secure_memzero(scratch)
            logger.warning(
                "Keeping the drive's existing salt: config/keystore.encrypted from "
                "the earlier installation stays on the drive and is sealed under it. "
                "Remove that file (or pass a keystore to include) to get a fresh salt."
            )
            return old_salt, old_key, False
        salt = secrets.token_bytes(self.SALT_LENGTH)
        return salt, self._derive_encryption_key(password, hash_config, salt), True

    @staticmethod
    def _remove_previous_salt(previous_path: Path) -> None:
        """Remove ``config/salt.bin.previous`` (the name itself, never a link's target).

        Args:
            previous_path: The kept copy of the old salt.
        """
        try:
            os.unlink(previous_path)
        except FileNotFoundError:
            pass
        except OSError as error:
            logger.warning(
                "Could not remove %s (%s). It holds the drive's previous salt (no secret) "
                "and is recorded as part of this installation; remove it by hand.",
                previous_path.name,
                type(error).__name__,
            )

    @staticmethod
    def _file_identity(path: Path) -> Optional[Tuple[int, int, int, int]]:
        """What tells one file at ``path`` from the file that replaces it.

        Args:
            path: A name on the drive.

        Returns:
            ``(device, inode, size, mtime_ns)`` of the entry itself (no link
            is followed), or None when there is none. A file renamed over the
            name differs in the inode where the file system has one, and in
            size or time elsewhere.
        """
        try:
            entry = os.lstat(path)
        except OSError:
            return None
        return (entry.st_dev, entry.st_ino, entry.st_size, entry.st_mtime_ns)

    @staticmethod
    def _wipe_buffer(buffer) -> None:
        """Zero and close an ``io.BytesIO`` that held cleartext (None is accepted)."""
        if buffer is None or buffer.closed:
            return
        view = buffer.getbuffer()
        try:
            # in steps: one bytes(len(view)) would be a second buffer of that size
            zeros = bytes(min(len(view), 1024 * 1024))
            for start in range(0, len(view), len(zeros) or 1):
                stop = min(len(view), start + len(zeros))
                view[start:stop] = zeros[: stop - start]
        finally:
            try:
                view.release()
            except BufferError:
                pass
        try:
            buffer.close()
        except BufferError:
            # a view of it is still referenced (by the traceback of the error
            # that brought us here); its content is zeroed all the same
            pass

    def _carried_workspace_vault(
        self,
        portable_root: Path,
        password: SecureBytes,
        hash_config: Optional[Dict],
        key: bytes,
        salt_is_new: bool,
    ):
        """Open the workspace vault an earlier installation left on the drive (gitlab#396).

        Creation writes a new ``data/workspace.vault``. Whatever the old one
        held used to be gone with it, without a word. Now its files are
        carried over into the new vault - which needs the old vault to open:
        with the key of this run when the drive's salt is kept, otherwise
        with the key this password gives with the drive's old salt. A vault
        that does not open (another password or configuration, a damaged or
        planted file) stops the creation; nothing has been replaced by then.

        Args:
            portable_root: The installation directory on the drive.
            password: The master password.
            hash_config: The KDF configuration of this run.
            key: The key of this run.
            salt_is_new: False when ``key`` was derived with the drive's salt.

        Returns:
            ``(cleartext, salt)``: an ``io.BytesIO`` holding the old vault's
            cleartext tar archive (the caller wipes it with
            :meth:`_wipe_buffer`) and the bytes of the salt file it was sealed
            under (None: no salt file - the legacy fixed salt - or the salt of
            this run). ``(None, None)`` when the drive has no vault.

        Raises:
            USBCreationError: The vault is there and does not open.
        """
        import io

        vault_path = portable_root / self.DATA_DIR / self.VAULT_FILENAME
        try:
            entry = os.lstat(vault_path)
        except FileNotFoundError:
            return None, None
        except OSError as error:
            raise USBCreationError(
                f"Cannot examine {self.DATA_DIR}/{self.VAULT_FILENAME} on the drive."
            ) from error
        if self._is_link_like(entry) or not stat.S_ISREG(entry.st_mode):
            # No vault: creation and seal only ever write a regular file
            # there. A link, FIFO or the like planted at the name holds
            # nothing of the drive and is replaced (never written through)
            # when the new vault is renamed into place (gitlab#390).
            return None, None
        unopened = DriveDataUnopenedError(
            f"{self.DATA_DIR}/{self.VAULT_FILENAME} from an earlier installation is on the "
            "drive and does not open with this password, this key-derivation configuration "
            "and the drive's salt. Creating the drive would replace it and lose its files. "
            "Unlock it with the drive's own crypt.py and save the files (or decide that you "
            "do not need them), remove that file from the drive, and run create-usb again."
        )
        tag_length = 16
        if entry.st_size > self._MAX_VAULT_BYTES:
            # gitlab#398: not read - no seal can have written it
            raise USBCreationError(
                f"{self.DATA_DIR}/{self.VAULT_FILENAME} on the drive is larger than any "
                "vault this tool writes, so it is not a workspace vault and cannot be "
                "carried over. Move that file away (or remove it) and run create-usb again."
            )
        try:
            blob = self._read_drive_file(vault_path, self._MAX_VAULT_BYTES, "workspace vault")
        except USBCreationError as error:
            raise unopened from error
        if blob is None:  # removed between the two calls
            return None, None
        if len(blob) < self.NONCE_LENGTH + tag_length:
            raise unopened
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        def opened_with(candidate_key):
            """The vault's cleartext under this key, or None when it is not the key."""
            from cryptography.exceptions import InvalidTag

            body = blob[self.NONCE_LENGTH : -tag_length]
            cleartext = io.BytesIO(bytes(len(body) + 16))
            try:
                view = cleartext.getbuffer()
                try:
                    probe = Cipher(
                        # the key as it is: bytes(key) would be a copy
                        # nothing wipes (gitlab#398)
                        algorithms.AES(candidate_key),
                        modes.GCM(blob[: self.NONCE_LENGTH], blob[-tag_length:]),
                    ).decryptor()
                    written = probe.update_into(body, view)
                    probe.finalize()  # raises InvalidTag unless the vault is genuine
                finally:
                    view.release()
            except InvalidTag:
                self._wipe_buffer(cleartext)
                return None
            except BaseException:
                self._wipe_buffer(cleartext)
                raise
            cleartext.truncate(written)
            cleartext.seek(0)
            return cleartext

        try:
            if not salt_is_new:
                # the drive's salt is kept: the vault opens with this run's key
                cleartext = opened_with(key)
                if cleartext is None:
                    raise unopened
                return cleartext, None
            # gitlab#398: the salts the old vault can have been sealed under,
            # each read ONCE - the bytes that open the vault are the bytes
            # the caller puts back if the new vault cannot be written.
            #  1. config/salt.bin as it is (missing or shorter than 16 bytes:
            #     the legacy fixed salt of a drive from before per-drive salts);
            #  2. config/salt.bin.previous, which a re-creation leaves behind
            #     when it is cut off between the new salt and the new vault.
            candidates = []
            salt_refused = None
            try:
                recorded = self._read_drive_salt(portable_root / self.CONFIG_DIR / self.SALT_FILE)
                usable = recorded if recorded is not None and len(recorded) >= 16 else None
                candidates.append((usable or self._LEGACY_FIXED_SALT, recorded))
            except USBCreationError as error:
                salt_refused = error
            try:
                kept = self._read_drive_salt(
                    portable_root / self.CONFIG_DIR / self.PREVIOUS_SALT_FILE
                )
            except USBCreationError:
                kept = None
            if kept is not None and len(kept) >= 16 and all(kept != c[0] for c in candidates):
                candidates.append((kept, kept))
            for derivation_salt, recorded in candidates:
                old_key = self._derive_encryption_key(password, hash_config, derivation_salt)
                try:
                    cleartext = opened_with(old_key)
                finally:
                    secure_memzero(old_key)
                if cleartext is not None:
                    return cleartext, recorded
            if salt_refused is not None:
                # gitlab#397: not a question of the password
                raise USBCreationError(
                    f"{self.DATA_DIR}/{self.VAULT_FILENAME} from an earlier "
                    "installation is on the drive, but the drive's salt file is not a "
                    "regular file, so the vault cannot be opened and carried over. "
                    "Restore config/salt.bin from a copy of the drive, or remove the "
                    "vault if you do not need its files, and run create-usb again."
                ) from salt_refused
            raise unopened
        except USBCreationError:
            raise  # says what is wrong (the password, the salt file, the key derivation)
        except MemoryError as error:
            raise USBCreationError(
                f"Not enough memory to open {self.DATA_DIR}/{self.VAULT_FILENAME} "
                "for carrying its files over."
            ) from error
        except Exception as error:
            raise unopened from error

    def _load_or_create_salt(
        self, portable_root: Path, create: bool = False, reuse_existing: bool = False
    ) -> bytes:
        """Load this drive's per-drive KDF salt, or create one at USB-creation time.

        Salts are not secret, so the file is stored in plaintext. A unique random
        salt per drive defeats precomputation/rainbow-table attacks and ensures two
        drives sharing a password do not share a key.

        Backward compatibility: drives created before per-drive salts existed have no
        salt file; for those (create=False) we fall back to the legacy fixed salt so
        they remain verifiable. New drives (create=True) always get a random salt.

        Args:
            portable_root: The portable installation root on the USB drive.
            create: If True, generate and persist a new random salt when none exists.
            reuse_existing: Only with ``create``. False (the default) draws a
                fresh salt even when the drive already has a usable salt file
                (gitlab#395); True keeps that file, for the caller who knows
                that something sealed under it stays on the drive.

        Returns:
            The salt bytes to use for key derivation.
        """
        salt_path = portable_root / self.CONFIG_DIR / self.SALT_FILE

        try:
            if create and not reuse_existing:
                # Nothing is read: the entry is replaced whatever it is (the
                # write goes to a sibling that is renamed over the name).
                if os.path.isdir(salt_path) and not self._is_drive_link(salt_path):
                    raise USBCreationError(
                        f"{salt_path} on the drive is a directory; remove it and run "
                        "create-usb again."
                    )
                salt = None
            else:
                salt = self._read_drive_salt(salt_path)
        except USBCreationError:
            if not create:
                # Verify / unlock: the drive is not what creation left behind.
                raise
            # gitlab#390 / gitlab#391: at creation a salt "file" that is a
            # symbolic link, a FIFO, a device or oversized is not this drive's
            # salt - it is replaced by a fresh one below instead of being read
            # (which would take the salt from outside the drive, or block).
            if os.path.isdir(salt_path) and not self._is_drive_link(salt_path):
                raise USBCreationError(
                    f"{salt_path} on the drive is a directory; remove it and run "
                    "create-usb again."
                )
            logger.warning("Replacing a salt entry on the drive that is not a regular file")
            salt = None
        if salt is not None:
            if len(salt) >= 16:
                return salt
            logger.warning("USB salt file is too short; treating drive as un-salted")

        if create:
            salt = secrets.token_bytes(self.SALT_LENGTH)
            self._claim_drive_directory(salt_path.parent)
            self._write_drive_file(salt_path, salt)
            return salt

        # Pre-fix drive without a salt file: use the legacy fixed salt for compat.
        return self._LEGACY_FIXED_SALT

    @classmethod
    def _read_drive_salt(cls, salt_path: Path) -> Optional[bytes]:
        """Read the drive's salt file, which must be a small regular file.

        gitlab#391: ``exists()`` + ``read_bytes()`` followed a symbolic link
        (taking the "drive's" salt from anywhere on the host), blocked forever
        on a FIFO and read a file of any size.

        Args:
            salt_path: ``config/salt.bin`` of the installation.

        Returns:
            The file's bytes, or None when there is no such file.

        Raises:
            USBCreationError: The name is a link, not a regular file, larger
                than ``_MAX_SALT_BYTES`` or cannot be read.
        """
        return cls._read_drive_file(salt_path, cls._MAX_SALT_BYTES, "salt file")

    @classmethod
    def _read_drive_file(
        cls, path: Path, max_bytes: Optional[int], what: str = "file"
    ) -> Optional[bytes]:
        """Read a file of the (untrusted) drive that must be a regular file.

        gitlab#391 / gitlab#395: the one way a file that creation left on the
        drive is read back. A plain ``open()`` follows a symbolic link (taking
        the "drive's" data from anywhere on the host) and blocks forever on a
        FIFO; ``read()`` takes a file of any size. Same opening discipline as
        :meth:`_sha256_file`: no-follow, non-blocking, and the type is checked
        on the opened descriptor.

        Args:
            path: The file on the drive.
            max_bytes: Largest accepted size; None for no bound (a file whose
                size the drive's owner decides, like the workspace vault).
            what: Short name of the file for the error message.

        Returns:
            The file's bytes, or None when there is no such file.

        Raises:
            USBCreationError: The name is a link, not a regular file, larger
                than ``max_bytes`` or cannot be read.
        """
        refusal = USBCreationError(
            f"The drive's {what} ({path.name}) is not a regular file of the "
            "expected size; the drive was modified. Refusing to use it."
        )
        try:
            entry = os.lstat(path)
        except FileNotFoundError:
            return None
        except OSError as error:
            raise refusal from error
        if cls._is_link_like(entry) or not stat.S_ISREG(entry.st_mode):
            raise refusal
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_BINARY", 0)
        )
        try:
            fd = os.open(path, flags)
        except OSError as error:
            raise refusal from error
        try:
            opened = os.fstat(fd)
            # Where O_NOFOLLOW does not exist (Windows) the name could have
            # been swapped between the lstat and the open: the descriptor
            # must be the very file that was examined.
            # (Compared only where both calls report a file index: a
            # filesystem that gives 0 for one of them is not a swap.)
            same = not (entry.st_ino and opened.st_ino) or os.path.samestat(entry, opened)
            if not stat.S_ISREG(opened.st_mode) or not same:
                raise refusal
            # One byte more than allowed is enough to know it is too large.
            limit = None if max_bytes is None else max_bytes + 1
            chunks = []
            total = 0
            while limit is None or total < limit:
                step = (
                    cls._DRIVE_READ_STEP
                    if limit is None
                    else min(cls._DRIVE_READ_STEP, limit - total)
                )
                chunk = os.read(fd, step)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            data = b"".join(chunks)
        except OSError as error:
            raise refusal from error
        finally:
            os.close(fd)
        if max_bytes is not None and len(data) > max_bytes:
            raise refusal
        return data

    # Entries of a hash configuration that are no request for a stage.
    _DRIVE_CONFIG_NON_STAGE_KEYS = frozenset({"type", "algorithm", "derivation_config"})

    @classmethod
    def _unrun_drive_stages(cls, hash_config) -> Tuple[List[str], bool]:
        """What a hash configuration asks for that the drive's key derivation does not do.

        gitlab#399. The drive key is derived with ``multi_hash_password``,
        which runs hash rounds of a fixed set of algorithms and silently
        skips every other entry - the KDF sub-dicts (argon2, scrypt, balloon,
        hkdf, randomx), ``pbkdf2_iterations`` and hash names it has no branch
        for. When no entry applies it returns ``password || salt``, and the
        key is one SHA-256 of that. A drive made with
        ``keystore create-usb --enable-argon2`` was sealed exactly so.

        Args:
            hash_config: The configuration (flat, or with the hash rounds
                under ``derivation_config.hash_config``); None is the PBKDF2
                derivation and has nothing to judge.

        Returns:
            ``(names, stretched)``: the entries that ask for a stage which
            does not run (sorted), and whether at least one stage runs.
        """
        if not isinstance(hash_config, dict):
            return [], True
        from ..crypt_core import MULTI_HASH_PASSWORD_STAGES

        def rounds_of(value) -> int:
            if isinstance(value, dict):
                value = value.get("rounds", 0)
            if isinstance(value, bool):
                return int(value)
            return value if isinstance(value, int) else 0

        def asked_for(value) -> bool:
            if isinstance(value, dict):
                # a KDF sub-dict: asked for when enabled; one without the
                # member counts by its rounds
                if "enabled" in value:
                    return bool(value["enabled"])
                return rounds_of(value) > 0
            if isinstance(value, (bool, int)):
                return rounds_of(value) > 0
            return bool(value)

        hashes = hash_config
        unrun = set()
        nested = hash_config.get("derivation_config")
        if isinstance(nested, dict):
            # the function reads the hash rounds from there when present
            if isinstance(nested.get("hash_config"), dict):
                hashes = nested["hash_config"]
                unrun.update(
                    name
                    for name, value in hash_config.items()
                    if name not in cls._DRIVE_CONFIG_NON_STAGE_KEYS and asked_for(value)
                )
            kdfs = nested.get("kdf_config")
            if isinstance(kdfs, dict):
                unrun.update(name for name, value in kdfs.items() if asked_for(value))
        stretched = False
        for name, value in hashes.items():
            if name in cls._DRIVE_CONFIG_NON_STAGE_KEYS:
                continue
            if name in MULTI_HASH_PASSWORD_STAGES:
                count = value.get("rounds", 0) if isinstance(value, dict) else value
                if count is not None and not isinstance(count, int):
                    # 5.0, "5": no round count the stage can run - and not one
                    # to drop quietly from what is stored (review of gitlab#399)
                    unrun.add(name)
                    continue
                stretched = stretched or rounds_of(value) > 0
            elif asked_for(value):
                unrun.add(name)
        return sorted(str(name) for name in unrun), stretched

    @classmethod
    def _running_drive_stages(cls, hash_config) -> Optional[Dict]:
        """The part of a hash configuration the drive's key derivation runs.

        gitlab#399 (review): the configuration is stored on the drive
        (``config/hash_config.json``) and read back by the drive's own
        ``crypt.py`` and by ``verify-usb`` through an allowlist that rejects
        any name it does not know. The keystore command builds an entry for
        every stage - switched-off KDF sub-dicts and zeros included - so a
        drive made with ``keystore create-usb --sha512-rounds N`` could not
        be opened by its own script. The stored (and used) configuration is
        therefore reduced to what runs: the hash stages with rounds above
        zero, as plain numbers, in their order. The derived key is the same;
        the function skips everything else.

        Args:
            hash_config: A configuration that passed
                :meth:`_refuse_unrun_drive_stages` (None stays None).

        Returns:
            ``{stage: rounds}`` in the order of the configuration.
        """
        if hash_config is None:
            return None
        from ..crypt_core import MULTI_HASH_PASSWORD_STAGES

        hashes = hash_config
        nested = hash_config.get("derivation_config")
        if isinstance(nested, dict) and isinstance(nested.get("hash_config"), dict):
            hashes = nested["hash_config"]
        running: Dict[str, int] = {}
        for name, value in hashes.items():
            if name not in MULTI_HASH_PASSWORD_STAGES:
                continue
            if isinstance(value, dict):
                value = value.get("rounds", 0)
            if isinstance(value, int) and int(value) > 0:  # True is one round
                running[name] = int(value)
        return running

    @classmethod
    def _refuse_unrun_drive_stages(cls, hash_config) -> None:
        """Refuse to create a drive whose configuration asks for more than is derived.

        Args:
            hash_config: The key-derivation configuration of the new drive.

        Raises:
            USBCreationError: An entry asks for a stage that does not run, no
                stage applies at all, or BLAKE3 rounds are asked for without
                the BLAKE3 module (it would be replaced by BLAKE2b unsaid).
        """
        if hash_config is None:
            return
        from ..crypt_core import BLAKE3_AVAILABLE, MULTI_HASH_PASSWORD_STAGES

        runs = ", ".join(sorted(MULTI_HASH_PASSWORD_STAGES))
        unrun, stretched = cls._unrun_drive_stages(hash_config)
        if unrun:
            raise USBCreationError(
                "The portable drive's key derivation runs hash rounds only "
                f"({runs}). This configuration asks for "
                f"{', '.join(unrun)}, which would be ignored: the drive would not be "
                "protected by it (gitlab#399). Use hash-round options such as "
                "--sha512-rounds, or none at all for the default."
            )
        if not stretched:
            raise USBCreationError(
                "This key-derivation configuration applies no hash stage: the drive's "
                "key would be a single SHA-256 of password and salt (gitlab#399). Use "
                f"hash-round options ({runs}), or none at all for the default."
            )
        blake3 = hash_config.get("blake3")
        if isinstance(hash_config.get("derivation_config"), dict) and isinstance(
            hash_config["derivation_config"].get("hash_config"), dict
        ):
            blake3 = hash_config["derivation_config"]["hash_config"].get("blake3")
        if isinstance(blake3, dict):
            blake3 = blake3.get("rounds", 0)
        if isinstance(blake3, int) and blake3 > 0 and not BLAKE3_AVAILABLE:
            raise USBCreationError(
                "BLAKE3 rounds are configured but the blake3 module is not installed; the "
                "drive key would be derived with BLAKE2b instead (gitlab#399). Install "
                "blake3 or use another hash."
            )
        running = cls._running_drive_stages(hash_config)
        # the 1.4 line runs whirlpool; without its module an environment
        # switch meant for reading old files would put SHA-512 in its place
        from .. import crypt_core as _core

        if running.get("whirlpool") and not getattr(_core, "WHIRLPOOL_AVAILABLE", True):
            raise USBCreationError(
                "Whirlpool rounds are configured but the whirlpool module is not "
                "installed (gitlab#399). Install it or use another hash."
            )
        # What is stored on the drive must be what the drive's own reader
        # accepts, or the drive could not be opened by its own script.
        if cls._validated_drive_hash_config(dict(running)) is None:
            raise USBCreationError(
                "This key-derivation configuration is outside what a drive accepts when "
                f"it is opened (at most {cls._MAX_HASH_CONFIG_ROUNDS} rounds per hash "
                "stage); the drive could not be opened again (gitlab#399)."
            )

    # gitlab#397, 1.4 line: existing drives must keep opening. Releases up to
    # 1.4.9 derived the key with PBKDF2 whenever the configured chain raised;
    # a drive that was created in such a run was sealed under that key. So
    # OPENING a drive keeps the stand-in (and says so), while CREATING one
    # fails closed. The 1.5 line fails closed for both.
    LEGACY_PBKDF2_FALLBACK_ON_READ = True

    def _derive_encryption_key(
        self,
        password: SecureBytes,
        hash_config: Optional[Dict] = None,
        salt: Optional[bytes] = None,
        opening: bool = False,
    ) -> bytearray:
        """
        Derive encryption key from password using complex hash chaining system

        Uses the same multi-hash approach as the main CLI for consistency.
        PBKDF2 is used only when no hash config is provided; a configured
        chain that fails raises (gitlab#397), it is never replaced.

        Returns a bytearray, not bytes (gitlab#201): this key protects an
        encrypted keystore and the integrity manifest on removable media, and
        secure_memzero refuses immutable input -- it returned False and every
        caller discarded that, so the key stayed resident while the code read
        as if it had been wiped.

        Args:
            password: The master password.
            hash_config: Hash chaining configuration (same format as main CLI).
            salt: Per-drive KDF salt. If None, the legacy fixed salt is used (only
                appropriate for reading pre-fix drives); callers creating or verifying
                a drive must pass the drive's salt from _load_or_create_salt().
            opening: True when an existing drive is opened (verify-usb, the
                drive's own seal / unlock). Only then, and only where
                ``LEGACY_PBKDF2_FALLBACK_ON_READ`` is set, a chain that fails
                is replaced by PBKDF2 as earlier releases did - with a warning.
        """
        if salt is None:
            salt = self._LEGACY_FIXED_SALT

        if hash_config is None:
            # Fallback to simple PBKDF2 if no hash config provided
            return self._derive_key_pbkdf2_fallback(password, salt)

        try:
            # gitlab#399: creation refuses such a configuration up front
            # (_refuse_unrun_drive_stages). Here it can only come from opening a
            # drive that an earlier release made with it. The key is derived as it
            # was then - nobody is locked out of their data - and the user is told
            # what that key is worth. Not gated on anything: this is about whether
            # the drive is protected.
            unrun, stretched = self._unrun_drive_stages(hash_config)
            if unrun or not stretched:
                warning = (
                    "WARNING: this drive's key-derivation configuration "
                    + (
                        f"asks for {', '.join(unrun)}, which the drive's key derivation "
                        "does not run"
                        if unrun
                        else "applies no hash stage"
                    )
                    + ("" if stretched else "; the key is a single SHA-256 of password and salt")
                    + ". The drive is NOT protected the way its configuration says "
                    "(gitlab#399). Re-create it with hash-round options (--sha512-rounds), "
                    "and treat its password as exposed if the drive was out of your hands."
                )
                logger.warning(warning)
                eprint(warning)

            return self._hash_chain_key(password, hash_config, salt)

        except Exception as error:
            # gitlab#397: fail closed. This used to fall back to PBKDF2 on any
            # exception (a missing module, a failing KDF stage) with a log
            # line - a drive sealed, or probed, with far less work than the
            # configuration promises (the gitlab#287 class). PBKDF2 is used
            # only where no hash_config is given (above). Only the type of
            # the error is reported: its text can carry derivation details.
            if opening and self.LEGACY_PBKDF2_FALLBACK_ON_READ:
                # A drive with whirlpool rounds that 1.4.9 created on a
                # machine without the whirlpool module was sealed with SHA-512
                # in its place (1.4.9 substituted it without a word). The
                # chain refuses that substitution now (gitlab#294); for
                # OPENING such a drive it is reproduced - the drive opened
                # with 1.4.9 on this machine and has to keep opening.
                try:
                    wants_whirlpool = bool(
                        (self._running_drive_stages(hash_config) or {}).get("whirlpool")
                    )
                except Exception:
                    wants_whirlpool = False
                # as 1.4.9 did: also when the module is installed but fails
                # (the chain substitutes only where the module raises, so a
                # working module yields the real key here)
                if wants_whirlpool:
                    try:
                        key = self._hash_chain_key(
                            password, hash_config, salt, legacy_whirlpool_sha512=True
                        )
                    except Exception:
                        key = None
                    if key is not None:
                        warning = (
                            "WARNING: this drive's key derivation has Whirlpool rounds, but "
                            "the whirlpool module is not usable here; deriving with SHA-512 "
                            "in its place, as releases up to 1.4.9 did, so that a drive "
                            "created that way still opens. If it does not open, it was "
                            "created with the whirlpool module: install it. Re-create the "
                            "drive without Whirlpool rounds. (Release 1.5.0 does not open "
                            "it.)"
                        )
                        logger.warning(warning)
                        eprint(warning)
                        return key
                warning = (
                    "WARNING: the drive's configured key derivation failed "
                    f"({type(error).__name__}); deriving with PBKDF2 instead, as earlier "
                    "releases did, so that a drive created that way still opens. A drive "
                    "that opens like this is protected by PBKDF2 only, not by its "
                    "configuration - re-create it. (Release 1.5.0 refuses here.)"
                )
                logger.warning(warning)
                eprint(warning)
                return self._derive_key_pbkdf2_fallback(password, salt)
            raise USBCreationError(
                "The configured key derivation failed "
                f"({type(error).__name__}); refusing to fall back to PBKDF2."
            ) from error

    def _hash_chain_key(
        self,
        password: SecureBytes,
        hash_config: Dict,
        salt: bytes,
        legacy_whirlpool_sha512: bool = False,
    ) -> bytearray:
        """Run the configured hash chain and cut the result to the key length.

        Args:
            password: The master password.
            hash_config: The hash configuration.
            salt: The drive's salt.
            legacy_whirlpool_sha512: Reproduce the SHA-512 substitution for a
                missing whirlpool module (reading a drive made that way only).

        Returns:
            The drive key (the caller wipes it).
        """
        from ..crypt_core import multi_hash_password

        extra = {"legacy_whirlpool_sha512": True} if legacy_whirlpool_sha512 else {}
        hashed_password = multi_hash_password(
            password=bytes(password),
            salt=salt,
            hash_config=hash_config,
            quiet=True,  # Suppress output during USB creation
            progress=False,
            debug=False,
            **extra,
        )

        # Ensure we get exactly the key length we need (32 bytes for AES-256)
        if len(hashed_password) != self.KEY_LENGTH:
            # Hash the result to get the exact length we need
            import hashlib

            normalized = bytearray(hashlib.sha256(hashed_password).digest())
            del normalized[self.KEY_LENGTH :]
            secure_memzero(hashed_password)
            return normalized

        return bytearray(hashed_password)

    def _derive_key_pbkdf2_fallback(
        self, password: SecureBytes, salt: Optional[bytes] = None
    ) -> bytearray:
        """Fallback PBKDF2 key derivation.

        Args:
            password: The master password.
            salt: Per-drive KDF salt. If None, the legacy fixed salt is used (only
                appropriate for reading pre-fix drives).
        """
        if salt is None:
            salt = self._LEGACY_FIXED_SALT

        # Adjust iterations based on security profile
        iterations = {
            USBSecurityProfile.STANDARD: 100_000,
            USBSecurityProfile.HIGH_SECURITY: 500_000,
            USBSecurityProfile.PARANOID: 1_000_000,
        }[self.security_profile]

        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=self.KEY_LENGTH,
            salt=salt,
            iterations=iterations,
        )

        # bytearray, so secure_memzero can actually wipe it (gitlab#201).
        # The password buffer itself (SecureBytes is a bytearray): bytes()
        # would leave a copy nothing wipes (gitlab#398).
        return bytearray(kdf.derive(password))

    def _create_portable_config(self, custom_config: Optional[Dict], include_logs: bool) -> Dict:
        """Create portable configuration file"""
        config = {
            "portable_mode": True,
            "version": self.VERSION,
            "security_profile": self.security_profile.value,
            # Honest flags (gitlab#263): the workspace is protected only by the
            # explicit seal/unlock vault -- there is no transparent auto-encryption
            # and no secure-erase-on-eject implementation, so advertising either as
            # true was a false security assurance (CWE-311).
            "auto_encrypt_workspace": False,
            "secure_deletion_on_exit": False,
            "network_disabled": True,  # Air-gapped mode
            "logging_enabled": include_logs,
            "workspace_path": "data/",
            "keystore_path": (
                "config/keystore.encrypted"
                if custom_config and custom_config.get("include_keystore")
                else None
            ),
            "created_at": time.time(),
        }

        # Apply custom overrides
        if custom_config:
            config.update(custom_config)

        return config

    def _encrypt_keystore_to_usb(self, keystore_path: str, output_path: Path, key: bytes) -> Dict:
        """Encrypt and copy keystore to USB"""
        try:
            with open(keystore_path, "rb") as f:
                keystore_data = f.read()

            # Encrypt keystore data
            cipher = AESGCM(key)
            nonce = os.urandom(self.NONCE_LENGTH)

            encrypted_data = cipher.encrypt(nonce, keystore_data, None)

            # Write encrypted keystore
            self._write_drive_file(output_path, nonce + encrypted_data)

            return {
                "included": True,
                "original_size": len(keystore_data),
                "encrypted_size": len(nonce + encrypted_data),
                "path": str(output_path.name),
            }

        except Exception as e:
            raise USBCreationError(f"Failed to encrypt keystore: {e}")

    # Files that describe the workspace itself and must never be sealed into
    # the vault (they live alongside it, not inside it).
    _WORKSPACE_NON_VAULT_NAMES = frozenset({VAULT_FILENAME, ".workspace", "README.txt"})

    @classmethod
    def _bounded_listing(cls, where, budget: list) -> Optional[List[str]]:
        """The names in a directory, read one by one against the entry bound.

        gitlab#398: ``os.listdir`` materialises a listing of any size before
        a bound can apply.

        Args:
            where: A path or an open directory descriptor.
            budget: ``[entries seen so far]``, shared by one walk; updated.

        Returns:
            The names (unsorted), or None once the walk has seen more than
            ``_MAX_WORKSPACE_ENTRIES`` entries.

        Raises:
            OSError: The directory cannot be listed.
        """
        names: List[str] = []
        with os.scandir(where) as entries:
            for item in entries:
                budget[0] += 1
                if budget[0] > cls._MAX_WORKSPACE_ENTRIES:
                    return None
                names.append(item.name)
        return names

    @staticmethod
    def _same_identity(entry, identity) -> bool:
        """Whether a stat result is the file or directory ``(st_dev, st_ino)`` names.

        The device is compared on its own (also where a file system numbers
        no files, gitlab#398); the file number where both sides have one.
        """
        if identity is None:
            return False
        device, inode = identity
        if entry.st_dev != device:
            return False
        return not (inode and entry.st_ino) or entry.st_ino == inode

    @classmethod
    def _workspace_regular_files(
        cls, source_dir: Path, visited: Optional[dict] = None, bounded: bool = False
    ) -> List[Path]:
        """The regular files below ``source_dir``, never looking through a link.

        gitlab#395: ``rglob`` + ``is_symlink()`` did not know Windows
        junctions (directories to ``S_ISLNK``), so a junction in the workspace
        could pull a directory from anywhere on the host into the vault. Every
        entry is judged by its own ``lstat`` with :meth:`_is_link_like`; a
        link-like directory is not entered and a link-like file is left out.

        Args:
            source_dir: The directory whose files are sealed.
            visited: Receives ``{posix name of a directory ("" for
                source_dir): (st_dev, st_ino)}`` for every directory listed.
            bounded: Apply the depth and entry bounds of a seal (gitlab#398).

        Returns:
            The files in the order ``sorted(rglob("*"))`` gave them.
        """
        found: List[Path] = []
        pending: List[Tuple[Path, int, str, Any]] = [(source_dir, 0, "", None)]
        budget = [0]
        checked = bounded or visited is not None
        while pending:
            current, depth, relative, queued = pending.pop()
            # Only an entry that vanished is skipped: one that cannot be
            # examined must stop the seal (its caller removes the loose files).
            try:
                # gitlab#398: this walk has no descriptor to hold on to, so the
                # directory is examined before AND after it is listed (and
                # must be the one that was queued): names read from a
                # directory that was swapped meanwhile are not sealed.
                before = os.lstat(current) if checked else None
                if bounded:
                    names = cls._bounded_listing(current, budget)
                else:
                    names = os.listdir(current)
                if checked:
                    here = os.lstat(current)
                    identity = (here.st_dev, here.st_ino)
                    if (
                        cls._is_link_like(here)
                        or not stat.S_ISDIR(here.st_mode)
                        or (before.st_dev, before.st_ino) != identity
                        or (queued is not None and queued != identity)
                    ):
                        raise USBCreationError(
                            f"Cannot seal: {relative.rstrip('/') or current.name} was replaced while it "
                            "was listed. Nothing was sealed or removed."
                        )
                    if visited is not None:
                        visited[relative] = identity
            except FileNotFoundError:
                continue
            except OSError as error:
                raise USBCreationError(
                    f"Cannot seal: {current.name} cannot be listed. Nothing was sealed "
                    "or removed."
                ) from error
            if names is None:
                raise USBCreationError(
                    f"Cannot seal: {source_dir.name} holds more than "
                    f"{cls._MAX_WORKSPACE_ENTRIES} entries. Nothing was sealed or removed."
                )
            for name in names:
                path = current / name
                try:
                    entry = os.lstat(path)
                except FileNotFoundError:
                    continue
                except OSError as error:
                    raise USBCreationError(
                        f"Cannot seal: {name} cannot be examined. Nothing was sealed " "or removed."
                    ) from error
                if cls._is_link_like(entry):
                    continue
                if stat.S_ISDIR(entry.st_mode):
                    if bounded and depth >= cls._MAX_WORKSPACE_DEPTH:
                        raise USBCreationError(
                            f"Cannot seal: {relative}{name} is nested deeper than "
                            f"{cls._MAX_WORKSPACE_DEPTH} directories. Nothing was sealed "
                            "or removed."
                        )
                    pending.append(
                        (path, depth + 1, f"{relative}{name}/", (entry.st_dev, entry.st_ino))
                    )
                elif stat.S_ISREG(entry.st_mode):
                    found.append(path)
        if visited is not None:
            # keyed without the trailing separator, like the descriptor walk
            for key in [key for key in visited if key.endswith("/")]:
                visited[key[:-1]] = visited.pop(key)
        return sorted(found)

    @staticmethod
    def _walks_by_descriptor() -> bool:
        """Whether directories can be walked relative to open descriptors."""
        return (
            hasattr(os, "O_DIRECTORY")
            and hasattr(os, "O_NOFOLLOW")
            and os.open in os.supports_dir_fd
            and os.stat in os.supports_dir_fd
            and os.stat in os.supports_follow_symlinks
            and os.listdir in os.supports_fd
            and os.scandir in os.supports_fd
        )

    @classmethod
    def _iter_workspace_files(
        cls, source_dir: Path, skip_top: frozenset = frozenset(), visited: Optional[dict] = None
    ):
        """Yield ``(name, file, size)`` for each regular file below ``source_dir``.

        gitlab#396: where the platform allows it the tree is walked by
        descriptor - every directory is opened without following a link and
        its entries are examined and opened relative to that descriptor - so
        a directory swapped for a link while the walk is running cannot lead
        it out of the workspace. Elsewhere (Windows) the walk goes by path,
        with the checks of gitlab#395 (``lstat``, reparse points, the opened
        file must be the examined one).

        Symbolic links, junctions and anything that is neither a directory
        nor a regular file are left out. An entry that vanished is skipped;
        one that cannot be examined or read, or that changed its type, stops
        the walk: the caller of a seal removes the loose files afterwards.

        Args:
            source_dir: The directory whose files are sealed.
            skip_top: Names directly in ``source_dir`` that are left out.
            visited: Receives ``{posix name of a directory ("" for
                source_dir): (st_dev, st_ino)}`` for every directory walked
                (gitlab#398: what the clean-up after a seal compares).

        Yields:
            ``(posix name relative to source_dir, open binary file, size)``;
            the file is closed when the generator advances. The order is the
            one ``sorted(source_dir.rglob("*"))`` gave.

        Raises:
            USBCreationError: See above.
        """

        def unsealable(name: str, error: Optional[BaseException] = None) -> USBCreationError:
            refusal = USBCreationError(
                f"Cannot seal {name}: it cannot be read as the file or directory it was a "
                "moment ago. Nothing was sealed or removed."
            )
            refusal.__cause__ = error
            return refusal

        file_flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_BINARY", 0)
        )

        def opened_file(fd: int, walked: os.stat_result, name: str):
            # Unbuffered (gitlab#398): a buffered reader keeps cleartext in a
            # buffer of its own that nothing wipes.
            handle = os.fdopen(fd, "rb", buffering=0)
            try:
                opened = os.fstat(handle.fileno())
                # Where O_NOFOLLOW does not exist the descriptor must be the
                # very file that was examined.
                same = not (walked.st_ino and opened.st_ino) or os.path.samestat(walked, opened)
                if not stat.S_ISREG(opened.st_mode) or not same:
                    raise unsealable(name)
            except BaseException:
                handle.close()
                raise
            return handle, opened.st_size

        if not cls._walks_by_descriptor():
            try:
                top = os.lstat(source_dir)
            except OSError as error:
                raise unsealable(source_dir.name, error)
            if cls._is_link_like(top) or not stat.S_ISDIR(top.st_mode):
                raise USBCreationError(
                    f"Cannot seal: {source_dir.name} is not a directory (a symbolic link "
                    "or junction is not followed). Nothing was sealed or removed."
                )
            for path in cls._workspace_regular_files(source_dir, visited=visited, bounded=True):
                rel = path.relative_to(source_dir)
                if rel.parts and rel.parts[0] in skip_top:
                    continue
                name = rel.as_posix()
                try:
                    walked = os.lstat(path)
                    fd = os.open(path, file_flags)
                except FileNotFoundError:
                    continue  # gone since the walk: nothing left to lose
                except OSError as error:
                    raise unsealable(name, error)
                if cls._is_link_like(walked) or not stat.S_ISREG(walked.st_mode):
                    os.close(fd)
                    raise unsealable(name)
                handle, size = opened_file(fd, walked, name)
                with handle:
                    yield name, handle, size
            return

        dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)

        def too_deep(name: str) -> USBCreationError:
            return USBCreationError(
                f"Cannot seal: {name} is nested deeper than {cls._MAX_WORKSPACE_DEPTH} "
                "directories. Nothing was sealed or removed."
            )

        budget = [0]

        def listed(dir_fd: int, shown: str, key: str) -> List[str]:
            try:
                names = cls._bounded_listing(dir_fd, budget)
                if visited is not None:
                    here = os.fstat(dir_fd)
                    visited[key] = (here.st_dev, here.st_ino)
            except OSError as error:
                raise unsealable(shown, error)
            if names is None:
                raise USBCreationError(
                    f"Cannot seal: {source_dir.name} holds more than "
                    f"{cls._MAX_WORKSPACE_ENTRIES} entries. Nothing was sealed or removed."
                )
            return sorted(names)

        try:
            root_fd = os.open(source_dir, dir_flags)
        except OSError as error:
            raise USBCreationError(
                f"Cannot seal: {source_dir.name} is not a directory that can be opened "
                "(a symbolic link is not followed). Nothing was sealed or removed."
            ) from error
        # gitlab#398: an explicit stack instead of recursion - one open
        # directory and one list of names per level, in the order the
        # recursive walk had (a directory's entries before its next sibling).
        levels: List[Tuple[int, str, Any]] = []
        try:
            levels.append((root_fd, "", iter(listed(root_fd, source_dir.name, ""))))
            while levels:
                dir_fd, prefix, names = levels[-1]
                entry = next(names, None)
                if entry is None:
                    levels.pop()
                    os.close(dir_fd)
                    continue
                if not prefix and entry in skip_top:
                    continue
                name = prefix + entry
                try:
                    walked = os.stat(entry, dir_fd=dir_fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                except OSError as error:
                    raise unsealable(name, error)
                if stat.S_ISDIR(walked.st_mode):
                    if len(levels) > cls._MAX_WORKSPACE_DEPTH:
                        raise too_deep(name)
                    try:
                        sub_fd = os.open(entry, dir_flags, dir_fd=dir_fd)
                    except FileNotFoundError:
                        continue
                    except OSError as error:  # ELOOP / ENOTDIR: swapped since the lstat
                        raise unsealable(name, error)
                    try:
                        if not os.path.samestat(walked, os.fstat(sub_fd)):
                            raise unsealable(name)
                        below = iter(listed(sub_fd, name, name))
                    except BaseException:
                        os.close(sub_fd)
                        raise
                    levels.append((sub_fd, name + "/", below))
                elif stat.S_ISREG(walked.st_mode):
                    try:
                        fd = os.open(entry, file_flags, dir_fd=dir_fd)
                    except FileNotFoundError:
                        continue
                    except OSError as error:
                        raise unsealable(name, error)
                    handle, size = opened_file(fd, walked, name)
                    with handle:
                        yield name, handle, size
                # links, FIFOs, sockets, devices: never sealed
        finally:
            for dir_fd, _prefix, _names in levels:
                try:
                    os.close(dir_fd)
                except OSError:
                    pass

    def _build_workspace_vault(
        self,
        source_dir: Path,
        key: bytes,
        carried=None,
        skip_top: frozenset = frozenset(),
        sealed: Optional[list] = None,
        directories: Optional[dict] = None,
    ) -> Tuple[bytes, int]:
        """Pack and encrypt the workspace; nothing is written (gitlab#396).

        Every regular file under ``source_dir`` (except the top-level names in
        ``skip_top`` -- the vault, marker and README when the workspace root
        is sealed) is packed into a tar
        archive and encrypted with AES-256-GCM under ``key``. The result is
        ``nonce + ciphertext``, identical to :meth:`_encrypt_keystore_to_usb`.

        Args:
            source_dir: The workspace directory whose files are sealed.
            key: The 32-byte AES-256 key derived from the master password.
            carried: Cleartext tar archive of an earlier vault (``io.BytesIO``
                from :meth:`_carried_workspace_vault`) whose regular files
                are taken over first. A loose file with the name of a carried
                one - or one that would need a carried file to be a directory,
                or the other way round - is not sealed (it stays on the drive).
            skip_top: Names directly in ``source_dir`` that are left out.
            sealed: A list that receives ``(name, st_dev, st_ino, st_size,
                SHA-256 of the content)`` of every loose file that went into
                the vault (gitlab#397 / gitlab#398).
            directories: Receives the identity of every directory walked, as
                :meth:`_iter_workspace_files` records it.

        Returns:
            ``(vault bytes, number of files in it)``.

        Raises:
            USBCreationError: A file cannot be read, or the carried archive
                holds a member name that would leave the workspace.
        """
        import io
        import tarfile

        def entry(name: str, size: int) -> "tarfile.TarInfo":
            # A minimal, deterministic tar entry -- do not leak the host's
            # uid/gid/mtime, and pin owner-only mode inside the archive.
            info = tarfile.TarInfo(name=name)
            info.size = size
            info.mode = 0o600
            info.mtime = 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            return info

        import unicodedata

        file_count = 0
        # Member names and every directory they need - exactly as written, and
        # folded (gitlab#397): FAT / exFAT, macOS and Windows hold "Notes.txt"
        # and "notes.txt" as ONE file, so an archive with both would lose one
        # of them on unlock there.
        taken = {False: set(), True: set()}
        taken_dirs = {False: set(), True: set()}

        def spelled(name: str, folded: bool) -> str:
            return unicodedata.normalize("NFC", name).casefold() if folded else name

        def clashes(name: str, folded: bool = False) -> bool:
            # the same name, a file where a directory is needed, or the reverse:
            # an archive holding both could not be unlocked completely
            name = spelled(name, folded)
            parts = name.split("/")
            ancestors = {"/".join(parts[:i]) for i in range(1, len(parts))}
            return (
                name in taken[folded]
                or name in taken_dirs[folded]
                or bool(ancestors & taken[folded])
            )

        def take(name: str) -> None:
            for folded in (False, True):
                parts = spelled(name, folded).split("/")
                taken[folded].add("/".join(parts))
                taken_dirs[folded].update("/".join(parts[:i]) for i in range(1, len(parts)))

        limit = self._MAX_VAULT_CLEARTEXT_BYTES

        def too_large() -> USBCreationError:
            return USBCreationError(
                "Cannot seal: the workspace holds more than a vault can (about 2 GiB "
                "together). Move large files out of it - they can be encrypted one by one "
                "with 'crypt.py encrypt' - and seal again. Nothing was sealed or removed."
            )

        def changed(name: str) -> USBCreationError:
            return USBCreationError(
                f"Cannot seal {name}: it changed while it was read, so the vault would "
                "hold a mix of its old and new content. Close the program that writes to "
                "it and seal again. Nothing was sealed or removed."
            )

        def state(handle) -> tuple:
            # What makes it this file with this much content. Time stamps are
            # not part of it: whether the CONTENT stayed is told by the two
            # digests below, and a time stamp that moved with equal digests
            # (a reader that updates atime-like fields, a coarse clock) is no
            # change of what the vault holds.
            entry = os.fstat(handle.fileno())
            return (entry.st_dev, entry.st_ino, entry.st_size)

        def room(name: str, size: int) -> int:
            # An upper bound: header, content in whole blocks, and the
            # extended header a long or non-ASCII name gets.
            extra = 0
            encoded = len(name.encode("utf-8", "surrogateescape"))
            if encoded > 90 or not name.isascii():
                extra = 1024 + 512 * ((encoded + 64 + 511) // 512)
            return 512 + 512 * ((size + 511) // 512) + extra

        # gitlab#398: the archive is built in ONE allocation of the size it
        # will have. A buffer that grows is moved, and every move leaves the
        # cleartext written so far behind in memory nothing wipes. A first
        # pass takes every file's size (and refuses what no vault can hold
        # before any of it is read); the second pass packs exactly these
        # files at exactly these sizes - one that appeared, grew or shrank in
        # between stops the seal - so the buffer is never too small.
        # ``expected`` errs on the large side (it sizes the buffer), ``least``
        # on the small side (it refuses): nothing that fits is turned away.
        expected = 2 * 10240
        least = 0
        sizes: Dict[str, int] = {}
        with contextlib.closing(
            self._iter_workspace_files(source_dir, skip_top=skip_top)
        ) as loose_files:
            for name, _handle, size in loose_files:
                sizes[name] = size
                expected += room(name, size)
                least += 512 + size
                # (with a carried vault a loose file may give way to a carried
                # one of its name: there, what is too much is found while packing)
                if least > limit and carried is None:
                    raise too_large()
        if carried is not None:
            carried.seek(0)
            with tarfile.open(fileobj=carried, mode="r:") as old:
                for member in old.getmembers():
                    if member.type in (tarfile.REGTYPE, tarfile.AREGTYPE):
                        expected += room(member.name, member.size)
        # Never more than a vault can hold (plus the archive's end): what
        # does not fit is refused below, file by file, before it is read -
        # a refusal that says so, not a MemoryError.
        expected = min(expected, limit + 2 * 10240)
        buf = io.BytesIO()
        scratch: Optional[_WipedSource] = None
        carried_view = None
        blob = None
        try:
            buf.seek(expected - 1)
            buf.write(b"\x00")
            buf.seek(0)
            with tarfile.open(fileobj=buf, mode="w") as tar:
                if carried is not None:
                    carried.seek(0)
                    carried_view = carried.getbuffer()
                    # "r:" - a plain archive, as a seal writes it; never a
                    # compressed one that would be inflated here.
                    with tarfile.open(fileobj=carried, mode="r:") as old:
                        for member in old.getmembers():
                            # exactly the entries a seal writes: no sparse
                            # files, links or devices
                            if member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE):
                                continue
                            # judged on the raw name: pathlib would drop "" and "."
                            parts = member.name.split("/")
                            if any(part in ("", ".", "..") for part in parts) or clashes(
                                member.name
                            ):
                                raise USBCreationError(
                                    "The workspace vault on the drive holds a member whose "
                                    "name is not one a seal writes; it is not carried over. "
                                    "Unlock and check it, remove the vault and run "
                                    "create-usb again."
                                )
                            # what it took in the old archive (headers
                            # included), exactly: a vault that was sealed is
                            # never turned away by an estimate
                            taken_before = max(512, member.offset_data - member.offset) + 512 * (
                                (member.size + 511) // 512
                            )
                            if buf.tell() + taken_before > limit:
                                raise too_large()
                            if (
                                getattr(member, "sparse", None) is None
                                and 0 <= member.offset_data
                                and member.offset_data + member.size <= len(carried_view)
                            ):
                                # straight from the wiped buffer (gitlab#398)
                                content = _ViewSource(carried_view, member.offset_data, member.size)
                            else:
                                content = old.extractfile(member)
                                if content is None:
                                    continue
                            tar.addfile(entry(member.name, member.size), content)
                            take(member.name)
                            file_count += 1
                with contextlib.closing(
                    self._iter_workspace_files(source_dir, skip_top=skip_top, visited=directories)
                ) as loose_files:
                    for name, handle, size in loose_files:
                        if sizes.get(name) != size:
                            # not there, or of another size, when the buffer
                            # was sized
                            raise changed(name)
                        # A carried name is compared as written among the carried
                        # ones (they come out of one vault); a loose file gives way
                        # to a carried one also when only case or Unicode form
                        # tell them apart.
                        if carried is not None and clashes(name, folded=True):
                            logger.warning(
                                "The loose workspace file %r has the name of a file in the "
                                "vault that is carried over (or needs one of them to be a "
                                "directory; names are compared without regard to case); the "
                                "loose file is not sealed.",
                                name,
                            )
                            continue
                        if buf.tell() + room(name, size) > limit:
                            raise too_large()
                        # gitlab#398: a file that grew, shrank or was written to
                        # while it was read is not what the vault would hold - the
                        # archive would have a mix. The file is read a SECOND
                        # time and the two SHA-256 must agree: time stamps do
                        # not tell on a file system that keeps them to two
                        # seconds (FAT) when the size stays the same.
                        before = state(handle)
                        scratch = _WipedSource(handle)
                        try:
                            try:
                                tar.addfile(entry(name, size), scratch)
                            except OSError as error:
                                if error.errno is None:
                                    # tarfile's "unexpected end of data": shorter than it was
                                    raise changed(name) from error
                                code = errno.errorcode.get(error.errno, str(error.errno))
                                raise USBCreationError(
                                    f"Cannot seal {name}: it cannot be read ({code}). Nothing "
                                    "was sealed or removed."
                                ) from error
                            first = scratch.digest.digest()
                            if scratch.digest_of_the_rest() != hashlib.sha256().digest():
                                raise changed(name)  # longer than it was
                            handle.seek(0)
                            if scratch.digest_of_the_rest() != first:
                                raise changed(name)
                            if state(handle) != before or before[2] != size:
                                raise changed(name)
                        finally:
                            scratch.wipe()
                        take(name)
                        if sealed is not None:
                            sealed.append((name, before[0], before[1], size, first))
                        file_count += 1
            end = buf.tell()
            if end > limit:
                raise too_large()
            nonce = os.urandom(self.NONCE_LENGTH)
            # Encrypted straight from the archive's own buffer (no getvalue():
            # that is an immutable cleartext copy nothing can wipe) into the
            # one buffer that is the vault - nonce, ciphertext, tag, exactly
            # what AESGCM.encrypt() gives behind a nonce, without the copy
            # that joining them would make.
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

            blob = bytearray(self.NONCE_LENGTH + end + self.TAG_LENGTH)
            blob[: self.NONCE_LENGTH] = nonce
            encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
            view = buf.getbuffer()
            target = memoryview(blob)
            try:
                archive = view[:end]
                room_for_it = target[self.NONCE_LENGTH :]
                try:
                    written = encryptor.update_into(archive, room_for_it)
                finally:
                    for exported in (archive, room_for_it):
                        try:
                            exported.release()
                        except BufferError:
                            pass
                written += len(encryptor.finalize())
                if written != end:
                    raise USBCreationError("Cannot seal: the vault could not be encrypted.")
                tag_at = self.NONCE_LENGTH + end
                target[tag_at : tag_at + self.TAG_LENGTH] = encryptor.tag
            finally:
                for exported in (view, target):
                    try:
                        exported.release()
                    except BufferError:
                        pass
        finally:
            # every wipe on its own: none may be skipped because another
            # step of the clean-up failed
            try:
                if scratch is not None:
                    scratch.wipe()
            finally:
                try:
                    self._wipe_buffer(buf)
                finally:
                    if carried_view is not None:
                        try:
                            carried_view.release()
                        except BufferError:
                            pass
        return blob, file_count

    def _commit_workspace_vault(self, vault_path: Path, blob: bytes) -> bool:
        """Put a built vault in place: a new owner-only file renamed over the name.

        Args:
            vault_path: Destination path for the encrypted vault.
            blob: Result of :meth:`_build_workspace_vault`.

        Returns:
            Whether the drive confirmed that the vault is on the medium
            (:meth:`_write_drive_file`).
        """
        # The writer of every drive file (gitlab#389 / gitlab#390): a new
        # owner-only sibling (O_CREAT|O_EXCL|O_NOFOLLOW), written and synced,
        # then renamed over the name - a link planted there is replaced, never
        # written through, and no chmod by path follows (gitlab#391).
        return self._write_drive_file(vault_path, blob)

    # Whether the last _seal_and_clear kept the loose files because the drive
    # did not confirm the vault (gitlab#398); read by the drive's crypt.py.
    seal_unconfirmed = False

    def _seal_and_clear(self, source_dir: Path, vault_path: Path, key: bytes) -> Tuple[int, int]:
        """Seal ``source_dir`` into the vault and remove what was sealed (gitlab#397).

        ``crypt.py seal`` used to remove the whole directory afterwards - and
        with it whatever the seal had not taken: a file created while the
        seal was running, a FIFO, a link. Now exactly the files that are in
        the vault are removed (each only if it still is the file that was
        read, with the content that was read), then the directories that are
        empty.

        gitlab#398: nothing is removed when the drive did not confirm that
        the new vault is on the medium (``seal_unconfirmed`` is set then) -
        the loose files are the only other copy.

        Args:
            source_dir: The directory with the loose files (``data/unlocked``).
            vault_path: Destination path for the encrypted vault.
            key: The 32-byte AES-256 key derived from the master password.

        Returns:
            ``(files sealed, files and links left below source_dir)``; with 0
            left the directory itself is gone.
        """
        sealed: list = []
        directories: dict = {}
        outcome: dict = {}
        self.seal_unconfirmed = False
        count = self._seal_workspace_vault(
            source_dir, vault_path, key, sealed=sealed, directories=directories, outcome=outcome
        )
        if outcome.get("confirmed") is not True:
            self.seal_unconfirmed = True
            message = (
                f"WARNING: {vault_path.name} was written, but the drive did not confirm "
                "that it is on the medium. The loose files were NOT removed. Eject / "
                "unmount the drive safely, insert it again and run seal again - or check "
                "that the drive unlocks and remove the loose files by hand."
            )
            logger.warning(message)
            eprint(message)
            return count, len(sealed)
        # gitlab#398: by descriptor where the platform can (no directory of
        # the way is a link, whatever happens to the tree meanwhile), by path
        # elsewhere; neither recurses.
        kept: List[str] = []
        if self._clears_by_descriptor():
            self._remove_sealed_by_descriptor(source_dir, sealed, directories, kept)
            left = self._clear_by_descriptor(source_dir, directories)
        else:
            self._remove_sealed_by_path(source_dir, sealed, directories, kept)
            left = self._clear_by_path(source_dir, directories)
        if kept:
            shown = ", ".join(repr(name) for name in kept[:10])
            more = "" if len(kept) <= 10 else f" and {len(kept) - 10} more"
            message = (
                f"Not removed after the seal ({len(kept)}): {shown}{more} - no longer the "
                "file that was sealed, or its directory was replaced. Check and seal again."
            )
            logger.warning(message)
            eprint(message)
        if not left:
            try:
                os.rmdir(source_dir)
            except OSError:
                pass
        return count, left

    @classmethod
    def _clears_by_descriptor(cls) -> bool:
        """Whether the clean-up after a seal can go by directory descriptor."""
        return (
            cls._walks_by_descriptor()
            and os.unlink in os.supports_dir_fd
            and os.rmdir in os.supports_dir_fd
            and os.rename in os.supports_dir_fd
            and os.link in os.supports_dir_fd
        )

    @classmethod
    def _is_the_sealed_content(cls, handle, record) -> bool:
        """Whether an opened file is the one a seal read, content included.

        gitlab#398: size and time stamps do not tell (two-second time stamps,
        a same-size write), so the file is read again and its SHA-256
        compared with the one of the bytes that went into the vault.

        Args:
            handle: The file, opened unbuffered for reading.
            record: ``(name, st_dev, st_ino, st_size, SHA-256)`` as
                :meth:`_build_workspace_vault` recorded it.

        Returns:
            True for the same regular file with the same content.
        """
        _name, device, inode, size, digest = record
        entry = os.fstat(handle.fileno())
        if (
            not stat.S_ISREG(entry.st_mode)
            or entry.st_size != size
            or not cls._same_identity(entry, (device, inode))
        ):
            return False
        source = _WipedSource(handle)
        try:
            return hmac.compare_digest(source.digest_of_the_rest(), digest)
        finally:
            source.wipe()

    @classmethod
    def _matches_opened(cls, entry, opened) -> bool:
        """Whether a name (examined without following) is the opened, hashed file.

        Args:
            entry: ``lstat`` of the name.
            opened: ``fstat`` of the descriptor that was hashed.
        """
        if (
            not stat.S_ISREG(entry.st_mode)
            or cls._is_link_like(entry)
            or entry.st_size != opened.st_size
        ):
            return False
        if entry.st_ino and opened.st_ino:
            if entry.st_ino != opened.st_ino:
                return False
            if entry.st_dev and opened.st_dev and entry.st_dev != opened.st_dev:
                return False
        return True

    def _remove_hashed_leaf(
        self,
        name: str,
        leaf: str,
        opened,
        kept: List[str],
        dir_fd: Optional[int] = None,
        directory: Optional[str] = None,
    ) -> None:
        """Remove the file that was hashed - not whatever stands at its name now.

        gitlab#398: between the hash and an ``unlink`` by name the name can
        be given to another file. So the name is first moved to a random one
        in the same directory, THAT entry is compared with the hashed
        descriptor, and only then removed. An entry that is not the hashed
        file is put back with a hard link (which never replaces a name);
        where that is not possible it stays under the random name and is
        reported - it is never renamed over anything.

        Args:
            name: The file's name in the vault (for the report).
            leaf: Its name in its directory.
            opened: ``fstat`` of the descriptor that was hashed.
            kept: Receives what was not removed.
            dir_fd: The opened directory (walk by descriptor), or None.
            directory: The directory's path (walk by path).
        """

        def at(entry_name: str) -> str:
            return entry_name if dir_fd is not None else os.path.join(directory, entry_name)

        one = {"dir_fd": dir_fd} if dir_fd is not None else {}
        two = {"src_dir_fd": dir_fd, "dst_dir_fd": dir_fd} if dir_fd is not None else {}
        aside = f".{secrets.token_hex(8)}.sealed"
        try:
            os.stat(at(aside), follow_symlinks=False, **one)
        except FileNotFoundError:
            pass
        else:  # (a 64-bit random name that is taken: leave everything alone)
            kept.append(name)
            return
        os.rename(at(leaf), at(aside), **two)
        try:
            same = self._matches_opened(os.stat(at(aside), follow_symlinks=False, **one), opened)
        except OSError:
            same = False
        if same:
            os.unlink(at(aside), **one)
            return
        try:
            if os.link in os.supports_follow_symlinks:
                os.link(at(aside), at(leaf), follow_symlinks=False, **two)
            else:
                os.link(at(aside), at(leaf), **two)
            os.unlink(at(aside), **one)
            kept.append(name)
        except (OSError, NotImplementedError):
            kept.append(
                f"{name} (set aside as {aside} in its directory; it could not be put back "
                "under its name)"
            )

    @staticmethod
    def _sealed_file_flags() -> int:
        return (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_BINARY", 0)
        )

    def _remove_sealed_by_path(
        self, source_dir: Path, sealed: list, directories: dict, kept: List[str]
    ) -> None:
        """Remove the sealed files by path (platforms without ``dir_fd``).

        Args:
            source_dir: The directory that was sealed.
            sealed: The records of :meth:`_build_workspace_vault`.
            directories: The identities of the directories the seal walked.
            kept: Receives the names that were there and were not removed.
        """
        try:
            top = os.lstat(source_dir)
        except OSError:
            top = None
        if (
            top is None
            or self._is_link_like(top)
            or not self._same_identity(top, directories.get(""))
        ):
            logger.warning("The sealed directory was replaced during the seal; nothing removed.")
            kept.extend(record[0] for record in sealed)
            return
        for record in sealed:
            name = record[0]
            parents = name.split("/")[:-1]
            path = source_dir.joinpath(*name.split("/"))
            try:
                if parents:
                    parent = os.lstat(path.parent)
                    if (
                        self._is_link_like(parent)
                        or not stat.S_ISDIR(parent.st_mode)
                        or not self._same_identity(parent, directories.get("/".join(parents)))
                    ):
                        kept.append(name)
                        continue
                entry = os.lstat(path)
                if self._is_link_like(entry) or not stat.S_ISREG(entry.st_mode):
                    kept.append(name)
                    continue
                with os.fdopen(
                    os.open(path, self._sealed_file_flags()), "rb", buffering=0
                ) as handle:
                    same = self._is_the_sealed_content(handle, record)
                    opened = os.fstat(handle.fileno())
                # (closed first: an open file cannot be renamed on Windows)
                if same:
                    self._remove_hashed_leaf(
                        name, path.name, opened, kept, directory=str(path.parent)
                    )
                else:
                    kept.append(name)
            except FileNotFoundError:
                continue
            except OSError:
                kept.append(name)

    def _remove_sealed_by_descriptor(
        self, source_dir: Path, sealed: list, directories: dict, kept: List[str]
    ) -> None:
        """Remove the sealed files, each relative to its opened directory.

        Every directory on the way to a file is opened without following a
        link and must be the directory the seal walked; the file is opened
        relative to that descriptor, compared (identity, size, SHA-256) and
        removed relative to it. All descriptors are closed before this
        returns: the listing that follows must not come through one that was
        open while entries went (some file systems answer it from a stale
        snapshot).

        Args:
            source_dir: The directory that was sealed.
            sealed: The records of :meth:`_build_workspace_vault`.
            directories: The identities of the directories the seal walked.
            kept: Receives the names that were there and were not removed.
        """
        dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        try:
            root_fd = os.open(source_dir, dir_flags)
        except OSError:
            kept.extend(record[0] for record in sealed)
            return
        # the directory the previous file was in, kept open for the next one
        current_parts: Optional[tuple] = None
        current_fd = -1
        try:
            if not self._same_identity(os.fstat(root_fd), directories.get("")):
                logger.warning(
                    "The sealed directory was replaced during the seal; nothing removed."
                )
                kept.extend(record[0] for record in sealed)
                return
            for record in sealed:
                name = record[0]
                parts = tuple(name.split("/"))
                parents, leaf = parts[:-1], parts[-1]
                if parents != current_parts:
                    if current_fd >= 0:
                        os.close(current_fd)
                    current_fd, current_parts = -1, None
                    fd = os.dup(root_fd)
                    try:
                        for part in parents:
                            below = os.open(part, dir_flags, dir_fd=fd)
                            os.close(fd)
                            fd = below
                        if not self._same_identity(
                            os.fstat(fd), directories.get("/".join(parents))
                        ):
                            raise OSError(errno.ESTALE, "not the directory that was sealed")
                    except OSError:
                        os.close(fd)
                        kept.append(name)
                        continue
                    current_fd, current_parts = fd, parents
                try:
                    # examined before it is opened: what is no regular file
                    # (a FIFO, a device, a link) is not opened at all
                    examined = os.stat(leaf, dir_fd=current_fd, follow_symlinks=False)
                    if not stat.S_ISREG(examined.st_mode) or self._is_link_like(examined):
                        kept.append(name)
                        continue
                    leaf_fd = os.open(leaf, self._sealed_file_flags(), dir_fd=current_fd)
                except FileNotFoundError:
                    continue
                except OSError:
                    kept.append(name)
                    continue
                try:
                    with os.fdopen(leaf_fd, "rb", buffering=0) as handle:
                        same = self._is_the_sealed_content(handle, record)
                        if same:
                            # the descriptor stays open: its identity is what
                            # the entry is compared with
                            self._remove_hashed_leaf(
                                name, leaf, os.fstat(handle.fileno()), kept, dir_fd=current_fd
                            )
                        else:
                            kept.append(name)
                except FileNotFoundError:
                    continue
                except OSError:
                    kept.append(name)
        finally:
            if current_fd >= 0:
                os.close(current_fd)
            os.close(root_fd)

    def _clear_by_descriptor(self, source_dir: Path, directories: dict) -> int:
        """Remove the directories below ``source_dir`` that are empty.

        Args:
            source_dir: The directory that was sealed (it stays).
            directories: The identities of the directories the seal walked;
                ``source_dir`` must still be the one among them.

        Returns:
            How many entries are left below it: files, FIFOs, links and
            junctions (never entered), directories that cannot be examined,
            and what lies beyond the depth and entry bounds.
        """
        dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        try:
            root_fd = os.open(source_dir, dir_flags)
        except OSError:
            return 1
        # [descriptor, name in the parent, names still to visit, entries left,
        #  whether the seal walked it]
        levels: list = []
        budget = [0]
        result = 0
        # gitlab#398: only a directory the seal walked is removed when it is
        # empty; one that appeared since is not this seal's to remove.
        walked = set(directories.values())
        try:
            try:
                if not self._same_identity(os.fstat(root_fd), directories.get("")):
                    raise OSError(errno.ESTALE, "not the directory that was sealed")
                names = self._bounded_listing(root_fd, budget)
                if names is None:
                    raise OSError(errno.EOVERFLOW, "too many entries")
            except OSError:
                os.close(root_fd)
                return 1
            levels.append([root_fd, None, iter(names), 0, True])
            while levels:
                level = levels[-1]
                dir_fd, own_name = level[0], level[1]
                entry_name = next(level[2], None)
                if entry_name is None:
                    levels.pop()
                    os.close(dir_fd)
                    if not levels:
                        result = level[3]
                    elif level[3]:
                        levels[-1][3] += level[3]
                    elif not level[4]:
                        levels[-1][3] += 1
                    else:
                        try:
                            os.rmdir(own_name, dir_fd=levels[-1][0])
                        except OSError:
                            levels[-1][3] += 1
                    continue
                try:
                    entry = os.stat(entry_name, dir_fd=dir_fd, follow_symlinks=False)
                except OSError:
                    continue
                if not stat.S_ISDIR(entry.st_mode) or self._is_link_like(entry):
                    level[3] += 1
                    continue
                if len(levels) > self._MAX_WORKSPACE_DEPTH:
                    level[3] += 1  # not entered: it stays
                    continue
                try:
                    sub_fd = os.open(entry_name, dir_flags, dir_fd=dir_fd)
                except OSError:
                    level[3] += 1
                    continue
                try:
                    inside = os.fstat(sub_fd)
                    if not os.path.samestat(entry, inside):
                        raise OSError(errno.ESTALE, "replaced")
                    below = self._bounded_listing(sub_fd, budget)
                    if below is None:
                        raise OSError(errno.EOVERFLOW, "too many entries")
                except OSError:
                    os.close(sub_fd)
                    level[3] += 1
                    continue
                levels.append(
                    [sub_fd, entry_name, iter(below), 0, (inside.st_dev, inside.st_ino) in walked]
                )
        finally:
            for level in levels:
                try:
                    os.close(level[0])
                except OSError:
                    pass
        return result

    def _clear_by_path(self, source_dir: Path, directories: dict) -> int:
        """:meth:`_clear_by_descriptor` for platforms without ``dir_fd``."""
        budget = [0]
        try:
            top_entry = os.lstat(source_dir)
            if self._is_link_like(top_entry) or not self._same_identity(
                top_entry, directories.get("")
            ):
                return 1
            top = self._bounded_listing(source_dir, budget)
        except OSError:
            return 1
        if top is None:
            return 1
        # [path, names still to visit, entries left, whether the seal walked it]
        levels: list = [[str(source_dir), iter(top), 0, True]]
        result = 0
        walked = set(directories.values())
        while levels:
            level = levels[-1]
            entry_name = next(level[1], None)
            if entry_name is None:
                levels.pop()
                if not levels:
                    result = level[2]
                elif level[2]:
                    levels[-1][2] += level[2]
                elif not level[3]:
                    levels[-1][2] += 1
                else:
                    try:
                        os.rmdir(level[0])
                    except OSError:
                        levels[-1][2] += 1
                continue
            below = os.path.join(level[0], entry_name)
            try:
                entry = os.lstat(below)
            except OSError:
                continue
            if not stat.S_ISDIR(entry.st_mode) or self._is_link_like(entry):
                level[2] += 1
                continue
            if len(levels) > self._MAX_WORKSPACE_DEPTH:
                level[2] += 1
                continue
            try:
                names = self._bounded_listing(below, budget)
            except OSError:
                names = None
            if names is None:
                level[2] += 1
                continue
            levels.append([below, iter(names), 0, (entry.st_dev, entry.st_ino) in walked])
        return result

    def _seal_workspace_vault(
        self,
        source_dir: Path,
        vault_path: Path,
        key: bytes,
        sealed: Optional[list] = None,
        directories: Optional[dict] = None,
        outcome: Optional[dict] = None,
    ) -> int:
        """Seal the workspace's regular files into an authenticated vault.

        :meth:`_build_workspace_vault` packs and encrypts everything first;
        only then is the vault written to a temp file and atomically moved
        into place (:meth:`_commit_workspace_vault`), so a reader never sees
        a partial vault and a file that cannot be read leaves the old vault
        untouched.

        Symlinks are skipped rather than followed: a symlink in the workspace
        must not pull its target's contents into the encrypted archive.

        Args:
            source_dir: The workspace directory whose files are sealed.
            vault_path: Destination path for the encrypted vault.
            key: The 32-byte AES-256 key derived from the master password.
            sealed: See :meth:`_build_workspace_vault`.
            directories: See :meth:`_build_workspace_vault`.
            outcome: Receives ``{"confirmed": bool}`` - whether the drive
                confirmed that the vault is on the medium (gitlab#398).

        Returns:
            The number of files sealed into the vault.
        """
        # gitlab#396: the vault, marker and README are left out where they
        # live - in the directory the vault is in. `crypt.py seal` seals
        # data/unlocked/ and removes it afterwards: a user's file called
        # README.txt there has to go into the vault like any other.
        try:
            seals_workspace_root = os.path.samefile(source_dir, vault_path.parent)
        except OSError:
            seals_workspace_root = False
        blob, file_count = self._build_workspace_vault(
            source_dir,
            key,
            skip_top=self._WORKSPACE_NON_VAULT_NAMES if seals_workspace_root else frozenset(),
            sealed=sealed,
            directories=directories,
        )
        confirmed = self._commit_workspace_vault(vault_path, blob)
        if outcome is not None:
            outcome["confirmed"] = confirmed is True
        return file_count

    def _unlock_workspace_vault(self, vault_path: Path, dest_dir: Path, key: bytes) -> int:
        """Decrypt and extract a workspace vault into ``dest_dir``.

        AES-256-GCM authenticates the whole archive, so a wrong key or any
        tampering raises before a single byte is written. As defense in depth
        against a forged archive, each member is resolved against ``dest_dir``
        and any name that would escape it (``..`` traversal or an absolute
        path) is refused; only regular files are extracted.

        Args:
            vault_path: The encrypted vault to open.
            dest_dir: Directory to extract into (created if absent).
            key: The 32-byte AES-256 key derived from the master password.

        Returns:
            The number of files extracted.

        Raises:
            USBCreationError: on a truncated vault or an unsafe member name.
            cryptography.exceptions.InvalidTag: on wrong key / tampering.
        """
        import io
        import tarfile

        # Not read_bytes(): that follows a link and blocks on a FIFO (gitlab#395).
        # Bounded (gitlab#398): no seal writes a larger vault.
        blob = self._read_drive_file(vault_path, self._MAX_VAULT_BYTES, "workspace vault")
        if blob is None:
            raise FileNotFoundError(str(vault_path))
        if len(blob) <= self.NONCE_LENGTH:
            raise USBCreationError("Workspace vault is truncated or corrupt")
        nonce, ciphertext = blob[: self.NONCE_LENGTH], blob[self.NONCE_LENGTH :]
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)

        # gitlab#418: the destination is claimed as a real directory (never a
        # link, never created through one) and every member is written
        # relative to directories opened without following links.
        claimed = self._claim_unlock_directory(dest_dir)
        root_fd = self._open_unlock_root(dest_dir, claimed)
        count = 0
        try:
            with tarfile.open(fileobj=io.BytesIO(plaintext), mode="r") as tar:
                for member in tar.getmembers():
                    if not member.isfile():
                        # Only regular files are ever sealed; ignore anything else
                        # (dirs are recreated implicitly, links are never trusted).
                        continue
                    parts = self._vault_member_parts(member.name)
                    extracted = tar.extractfile(member)
                    if extracted is None:
                        continue
                    # gitlab#391: written to a new owner-only file that is renamed
                    # into place, so a link standing at the member's name is
                    # replaced, never written through.
                    try:
                        if root_fd is not None:
                            self._extract_member_by_descriptor(root_fd, parts, extracted.read())
                        else:
                            self._extract_member_by_path(dest_dir, parts, extracted.read())
                    except OSError as error:
                        # e.g. a directory standing at the member's name
                        raise USBCreationError(
                            "Cannot write vault member "
                            f"{sanitize_for_display(str(member.name))[:200]}: "
                            f"{sanitize_for_display(str(error))}"
                        ) from error
                    count += 1
        finally:
            if root_fd is not None:
                try:
                    os.close(root_fd)
                except OSError:
                    pass
        return count

    @classmethod
    def _unlock_link_refusal(cls, path) -> USBCreationError:
        """The refusal for a link where decrypted data would be written (gitlab#418)."""
        return USBCreationError(
            f"{sanitize_for_display(str(path))} on the drive is a symbolic link or "
            "junction, or not a directory; refusing to write decrypted data through it. "
            "Decrypted data is only written to a real directory on the drive: remove the "
            "link (it is not part of the installation) and run the command again."
        )

    @classmethod
    def _claim_unlock_directory(cls, dest_dir: Path):
        """Create the unlock destination, or accept an existing real directory.

        gitlab#418: ``mkdir(exist_ok=True)`` followed by ``resolve()`` accepted
        a link planted at ``data/unlocked`` and extracted the vault's cleartext
        to wherever it pointed, outside the drive, while saying "unlocked into
        data/unlocked". ``verify-usb`` does not look below ``data/``.

        Args:
            dest_dir: The directory to extract into. Its parent (the drive's
                workspace) is created if it is missing.

        Returns:
            os.stat_result: The ``lstat`` of the claimed directory.

        Raises:
            USBCreationError: ``dest_dir`` is a link of any kind or not a directory.
        """

        def cannot(path, error) -> USBCreationError:
            return USBCreationError(
                f"Cannot examine {sanitize_for_display(str(path))}: "
                f"{sanitize_for_display(str(error.strerror or type(error).__name__))}"
            )

        # The drive's workspace directory itself (data/) is examined first and
        # must be a real directory: nothing is created through a link there,
        # and only this one level is created when it is missing.
        parent = dest_dir.parent
        try:
            above = os.lstat(parent)
        except FileNotFoundError:
            try:
                os.mkdir(parent)
                above = os.lstat(parent)
            except OSError as error:
                raise cannot(parent, error) from error
        except OSError as error:
            raise cannot(parent, error) from error
        if cls._is_link_like(above) or not stat.S_ISDIR(above.st_mode):
            raise cls._unlock_link_refusal(parent)
        try:
            # owner-only: it will hold decrypted files (an existing directory
            # keeps the mode it has)
            os.mkdir(dest_dir, 0o700)  # never follows a link in the final component
        except FileExistsError:
            pass  # a directory - or a link, also a dangling one: examined next
        except OSError as error:
            raise cannot(dest_dir, error) from error
        try:
            entry = os.lstat(dest_dir)
        except OSError as error:
            raise cannot(dest_dir, error) from error
        if cls._is_link_like(entry) or not stat.S_ISDIR(entry.st_mode):
            raise cls._unlock_link_refusal(dest_dir)
        return entry

    @staticmethod
    def _extracts_by_descriptor() -> bool:
        """Whether vault members can be written relative to open directories."""
        return (
            hasattr(os, "O_DIRECTORY")
            and hasattr(os, "O_NOFOLLOW")
            and os.open in os.supports_dir_fd
            and os.mkdir in os.supports_dir_fd
            and os.rename in os.supports_dir_fd
            and os.unlink in os.supports_dir_fd
        )

    @classmethod
    def _unlock_dir_flags(cls) -> int:
        """Flags that open a directory itself, never what a link there points to."""
        return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)

    @classmethod
    def _open_unlock_root(cls, dest_dir: Path, claimed) -> Optional[int]:
        """Open the claimed destination without following a link.

        Args:
            dest_dir: The destination :meth:`_claim_unlock_directory` accepted.
            claimed: Its ``lstat`` from the claim.

        Returns:
            Optional[int]: The directory descriptor, or None where the
            platform cannot write relative to one (walk by path).

        Raises:
            USBCreationError: The name no longer leads to the claimed directory.
        """
        if not cls._extracts_by_descriptor():
            return None
        try:
            root_fd = os.open(dest_dir, cls._unlock_dir_flags())
        except OSError as error:
            raise cls._unlock_link_refusal(dest_dir) from error
        opened = os.fstat(root_fd)
        if (opened.st_dev, opened.st_ino) != (claimed.st_dev, claimed.st_ino):
            os.close(root_fd)
            raise cls._unlock_link_refusal(dest_dir)
        return root_fd

    @staticmethod
    def _vault_member_parts(name: str) -> List[str]:
        """Split a vault member name into safe path components (gitlab#418).

        Only relative names without ``..`` are extracted: no seal writes
        anything else, and a name is never resolved on the file system (that
        would chase a planted link).

        Args:
            name: The member name from the authenticated archive.

        Returns:
            List[str]: The components, the last one being the file name.

        Raises:
            USBCreationError: An absolute name, a drive, ``..`` or no file name.
        """
        text = str(name)
        refusal = USBCreationError(
            "Refusing to extract vault member outside workspace: "
            f"{sanitize_for_display(text)[:200]}"
        )
        if os.sep != "/":
            text = text.replace(os.sep, "/")
        if text.startswith("/") or os.path.splitdrive(text)[0] or "\x00" in text:
            raise refusal
        parts = [part for part in text.split("/") if part not in ("", ".")]
        if not parts or any(part == ".." for part in parts):
            raise refusal
        if text.endswith(("/", "/.")):
            raise refusal
        return parts

    @classmethod
    def _extract_member_by_descriptor(cls, root_fd: int, parts: List[str], data: bytes) -> None:
        """Write one vault member below an opened destination directory.

        Every directory on the way is created (if missing) and opened
        relative to its parent without following a link, and the file is
        written to an exclusive sibling that is renamed into place inside the
        opened directory - a name swapped for a link meanwhile is not used.

        Args:
            root_fd: The opened destination directory.
            parts: The member's path components.
            data: Its content.

        Raises:
            USBCreationError: A link or a non-directory stands on the way.
            OSError: The file cannot be written.
        """
        opened: List[int] = []
        current = root_fd
        try:
            for part in parts[:-1]:
                try:
                    os.mkdir(part, 0o700, dir_fd=current)  # for decrypted data
                except FileExistsError:
                    pass
                try:
                    below = os.open(part, cls._unlock_dir_flags(), dir_fd=current)
                except OSError as error:
                    raise USBCreationError(
                        "Refusing to extract vault member through a link or a "
                        f"non-directory: {sanitize_for_display('/'.join(parts))[:200]}"
                    ) from error
                opened.append(below)
                current = below
            leaf = parts[-1]
            tmp_name = f".{leaf}.{secrets.token_hex(8)}.tmp"
            flags = (
                os.O_CREAT
                | os.O_EXCL
                | os.O_WRONLY
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_BINARY", 0)
            )
            fd = os.open(tmp_name, flags, 0o600, dir_fd=current)
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
                    handle.flush()
                    try:
                        os.fsync(handle.fileno())
                    except OSError as sync_error:
                        if sync_error.errno not in _FSYNC_UNSUPPORTED_ERRNOS:
                            raise
                        _durability_unconfirmed(sync_error)
                os.rename(tmp_name, leaf, src_dir_fd=current, dst_dir_fd=current)
            except BaseException:
                try:
                    os.unlink(tmp_name, dir_fd=current)
                except OSError:
                    pass
                raise
        finally:
            for descriptor in reversed(opened):
                try:
                    os.close(descriptor)
                except OSError:
                    pass

    @classmethod
    def _extract_member_by_path(cls, dest_dir: Path, parts: List[str], data: bytes) -> None:
        """Write one vault member by path (platforms without ``dir_fd``).

        Every directory on the way is examined without following a link
        before the write and again after it; one that is a link, or is no
        longer the directory that was examined, fails the extraction.

        Args:
            dest_dir: The claimed destination directory.
            parts: The member's path components.
            data: Its content.

        Raises:
            USBCreationError: A link or a non-directory stands on the way.
            OSError: The file cannot be written.
        """
        shown = sanitize_for_display("/".join(parts))[:200]
        refusal = USBCreationError(
            f"Refusing to extract vault member through a link or a non-directory: {shown}"
        )

        def examined(path: Path):
            try:
                entry = os.lstat(path)
            except OSError as error:
                raise refusal from error
            if cls._is_link_like(entry) or not stat.S_ISDIR(entry.st_mode):
                raise refusal
            return entry

        levels = [(dest_dir, examined(dest_dir))]
        current = dest_dir
        for part in parts[:-1]:
            current = current / part
            try:
                os.mkdir(current, 0o700)  # for decrypted data
            except FileExistsError:
                pass
            levels.append((current, examined(current)))
        cls._write_drive_file(current / parts[-1], data)
        swapped = USBCreationError(
            f"A directory on the way to the vault member {shown} was replaced while it was "
            "written (this platform cannot write relative to an opened directory). The "
            "member may have been written OUTSIDE the drive's workspace: look for it where "
            "the replaced name points, and do not trust this drive."
        )
        for path, before in levels:
            try:
                after = os.lstat(path)
            except OSError as error:
                raise swapped from error
            if (
                cls._is_link_like(after)
                or not stat.S_ISDIR(after.st_mode)
                or (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino)
            ):
                raise swapped

    def _create_encrypted_workspace(
        self, workspace_dir: Path, key: bytes, sealed_files: Optional[int] = None
    ) -> Dict:
        """Create a genuinely encrypted workspace.

        The workspace is protected by a real AES-256-GCM vault sealed with the
        derived ``key`` (previously this method advertised encryption but never
        used the key). An initial vault is sealed immediately (by the caller
        when it passes ``sealed_files``, gitlab#396) so the workspace
        is encrypted from creation, and the marker/README describe the vault
        honestly: loose files placed in the directory are NOT encrypted until
        they are sealed. See gitlab#263 (F27, CWE-311).
        """
        try:
            vault_path = workspace_dir / self.VAULT_FILENAME
            # Genuinely use the key: seal the (initially empty) workspace.
            # gitlab#396: create_portable_usb builds the vault before it
            # replaces anything on the drive, puts it in place together with
            # the salt and passes the number of files it holds.
            if sealed_files is None:
                sealed_files = self._seal_workspace_vault(workspace_dir, vault_path, key)

            metadata = {
                "vault": self.VAULT_FILENAME,
                "algorithm": "AES-256-GCM",
                "sealed": True,
                "sealed_files": sealed_files,
                "created_at": time.time(),
                "security_profile": self.security_profile.value,
                "note": (
                    "Workspace contents are protected only when sealed inside "
                    f"{self.VAULT_FILENAME}. Files left loose in this directory "
                    "are NOT encrypted until you run 'python ../crypt.py seal'."
                ),
            }

            metadata_path = workspace_dir / ".workspace"
            self._write_drive_file(metadata_path, json.dumps(metadata, indent=2).encode("utf-8"))

            # Honest README: the directory is NOT transparently encrypted. Data
            # at rest is protected only inside the sealed vault; the seal/unlock
            # commands manage it, and per-file encrypt/decrypt is also available.
            readme_content = f"""# USB Workspace (sealed vault)

Data at rest in this workspace is protected by an AES-256-GCM vault named
"{self.VAULT_FILENAME}". IMPORTANT: files you drop loose into this directory
are NOT encrypted until you seal them. Only the contents inside the vault are
protected at rest.

## Sealed-workspace workflow

### Unlock the vault to work on your files
```bash
python3 ../crypt.py unlock
# → decrypts {self.VAULT_FILENAME} into data/unlocked/
```

### Seal the workspace again when you are done
```bash
python3 ../crypt.py seal
# → re-encrypts the files under data/unlocked/ into {self.VAULT_FILENAME}
#   and removes the loose plaintext copies. If a file changes while it is
#   sealed, nothing is sealed or removed; if the drive does not confirm the
#   vault write, the loose files are kept. Both cases are reported.
```

The password is read from the CRYPT_PASSWORD environment variable, or you are
prompted. Never pass it on the command line: other users on the machine can
read the process arguments and your shell records them in history.

## Per-file encryption (alternative)

To encrypt/decrypt individual files instead of the whole workspace:
```bash
python3 ../crypt.py encrypt -i /path/to/file.txt   # → data/file.txt.enc
python3 ../crypt.py decrypt -i file.txt.enc         # → stdout (or -o <file>)
```

## Security notes
- AES-256-GCM (authenticated) with the same key derivation as the main CLI.
- Tampering with {self.VAULT_FILENAME} or using the wrong password is detected
  and refused on unlock.
- After sealing, delete any leftover plaintext under data/unlocked/ that you no
  longer need — only the vault is encrypted.
"""

            readme_path = workspace_dir / "README.txt"
            self._write_drive_file(readme_path, readme_content.encode("utf-8"))

            return {
                "created": True,
                "path": str(workspace_dir.name),
                "encryption": "AES-256-GCM",
                "vault": self.VAULT_FILENAME,
                "sealed_files": sealed_files,
            }

        except Exception as e:
            raise USBCreationError(f"Failed to create workspace: {e}")

    def _create_autorun_files(self, usb_root: Path, portable_root: Path) -> Dict:
        """Create auto-run files for different platforms"""
        autorun_info = {"files_created": []}

        try:
            # Windows autorun.inf
            autorun_inf = usb_root / "autorun.inf"
            autorun_content = f"""[AutoRun]
open={portable_root.name}/openssl_encrypt.exe
icon={portable_root.name}/openssl_encrypt.exe,0
label=OpenSSL Encrypt Portable
action=Launch OpenSSL Encrypt Portable

[Content]
MusicFiles=false
PictureFiles=false
VideoFiles=false
"""

            self._write_drive_file(autorun_inf, autorun_content.encode("utf-8"), mode=0o644)
            autorun_info["files_created"].append("autorun.inf")

            # Linux/Unix autorun script
            autorun_sh = usb_root / "autorun.sh"
            autorun_script = f"""#!/bin/bash
# OpenSSL Encrypt Portable Auto-Launch Script

SCRIPT_DIR="$(cd "$(dirname "${{BASH_SOURCE[0]}}")" && pwd)"
PORTABLE_DIR="$SCRIPT_DIR/{portable_root.name}"

if [ -x "$PORTABLE_DIR/openssl_encrypt" ]; then
    echo "Launching OpenSSL Encrypt Portable..."
    cd "$PORTABLE_DIR"
    ./openssl_encrypt --portable-mode
else
    echo "OpenSSL Encrypt executable not found or not executable"
    echo "Please check the installation in $PORTABLE_DIR"
fi
"""

            self._write_drive_file(autorun_sh, autorun_script.encode("utf-8"), mode=0o755)
            autorun_info["files_created"].append("autorun.sh")

            # macOS .autorun file
            autorun_mac = usb_root / ".autorun"
            self._write_drive_file(
                autorun_mac,
                f"{portable_root.name}/openssl_encrypt --portable-mode\n".encode("utf-8"),
                mode=0o644,
            )
            autorun_info["files_created"].append(".autorun")

            return autorun_info

        except Exception as e:
            raise USBCreationError(f"Failed to create autorun files: {e}")

    # Bound on how much of any single file the verifier will hash. The drive is
    # untrusted (gitlab#132); this stops a substituted huge file, or a FIFO /
    # symlink to an unbounded stream (e.g. /dev/zero), from exhausting memory or
    # looping forever. A legitimate tool file is far smaller; a file exceeding
    # this simply hashes differently and surfaces as tampered.
    _MAX_HASH_BYTES = 1 * 1024 * 1024 * 1024  # 1 GiB
    # Bound on the .integrity blob read before authentication (it is a small
    # JSON manifest; an attacker could otherwise plant a multi-GB file there).
    _MAX_INTEGRITY_BYTES = 128 * 1024 * 1024  # 128 MiB

    # config/hash_config.json is plaintext, unauthenticated, and sits on the
    # drive being verified, yet its contents set the KDF work factor before
    # any integrity check runs (gitlab#200). It is a handful of small
    # integers; anything larger is an attack, not a drive.
    _MAX_HASH_CONFIG_BYTES = 64 * 1024

    # An allowlist rather than a per-key ceiling, because the file is
    # unauthenticated: there is no reason to honour a shape create-usb never
    # writes. These are exactly the keys the CLI builds (crypt_cli.py, the
    # create-usb/verify-usb hash_config blocks), plus the "type" that
    # multi_hash_password mutates in. A memory-hard block (argon2, scrypt,
    # balloon, derivation_config) is not among them, so the OOM vector is
    # refused by shape.
    _ALLOWED_HASH_CONFIG_ROUNDS = frozenset(
        {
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
            "pbkdf2_iterations",
        }
    )
    # Well above any real configuration (the CLI's own presets top out in the
    # low millions of PBKDF2 iterations) and far below a denial of service.
    _MAX_HASH_CONFIG_ROUNDS = 10_000_000
    _ALLOWED_HASH_CONFIG_TYPES = frozenset({"id", "i", "d", "argon2id", "argon2i", "argon2d"})

    @classmethod
    def _validated_drive_hash_config(cls, raw: Any) -> Optional[Dict]:
        """Accept a hash_config read off an untrusted drive, or reject it.

        Returns None rather than raising: the caller's contract for "no
        usable stored config" is already None, and a refused config must
        fall back to the built-in derivation exactly as a missing file does
        -- not abort the verification the user asked for.
        """
        if not isinstance(raw, dict):
            return None

        for key, value in raw.items():
            if key == "type":
                if value not in cls._ALLOWED_HASH_CONFIG_TYPES:
                    return None
                continue
            if key not in cls._ALLOWED_HASH_CONFIG_ROUNDS:
                return None
            # bool is an int subclass; reject it and every non-int explicitly.
            if isinstance(value, bool) or not isinstance(value, int):
                return None
            if not (0 <= value <= cls._MAX_HASH_CONFIG_ROUNDS):
                return None

        return raw

    def _sha256_file(self, path: Path) -> str:
        """SHA-256 of a regular file on a drive we do not trust.

        The digest covers at most the first ``_MAX_HASH_BYTES`` of the file
        (gitlab#418: creation and verification report a larger file as
        covered in part, see :meth:`_note_partial_coverage`).

        Streamed in fixed-size chunks and hard-bounded so a very large
        attacker-supplied file cannot exhaust memory (gitlab#132), and opened
        so that a substituted non-regular file cannot hang or redirect the
        read (gitlab#202).

        The byte bound alone did NOT deliver what its previous docstring
        claimed: `open(path, "rb")` on a FIFO blocks inside open() itself,
        before a single byte is read, so a manifest-listed file replaced by a
        named pipe hung verify-usb forever -- on the exact path whose job is
        to report tampering. O_NONBLOCK makes that open return instead, and
        the S_ISREG check turns the substitution into a refusal.

        O_NOFOLLOW likewise refuses a listed name replaced by a symlink,
        which would otherwise read a file from outside the drive entirely.

        Raises:
            OSError: If the path is not a regular file, or is a symlink. The
                callers treat that as tampering, which is the correct
                verdict: a real manifest lists regular files, so anything
                else at that path is a substitution.
        """
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(path, flags)
        try:
            opened = os.fstat(fd)
            mode = opened.st_mode
            if not stat.S_ISREG(mode):
                raise OSError(f"Not a regular file: {path}")
            # Clear O_NONBLOCK now that we know it is a regular file, so the
            # reads below behave normally.
            if hasattr(os, "O_NONBLOCK"):
                import fcntl

                fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) & ~os.O_NONBLOCK)

            h = hashlib.sha256()
            remaining = self._MAX_HASH_BYTES
            with os.fdopen(fd, "rb") as f:
                fd = None  # fdopen owns it now
                while remaining > 0:
                    chunk = f.read(min(1024 * 1024, remaining))
                    if not chunk:
                        break
                    h.update(chunk)
                    remaining -= len(chunk)
            return h.hexdigest()
        finally:
            if fd is not None:
                os.close(fd)

    def _refuse_oversized_installation_file(self, option: str, candidate) -> None:
        """Refuse a file for the installation that is larger than a digest covers.

        gitlab#418: the drive's integrity check hashes the first
        ``_MAX_HASH_BYTES`` of a file. A larger file would be recorded by a
        digest that says nothing about what follows that part, so it is
        refused when it is handed in - before anything is written.

        Args:
            option: The option that names the file (for the message).
            candidate: Its path, or None.

        Raises:
            USBCreationError: The file is larger than a digest covers.
        """
        if not candidate:
            return
        try:
            size = os.stat(candidate).st_size
        except OSError:
            return  # reported by the checks that read the file
        if size > self._MAX_HASH_BYTES:
            raise USBCreationError(
                f"{option}: {sanitize_for_display(str(candidate))} is larger than "
                f"{self._MAX_HASH_BYTES} bytes, the part of a file the drive's integrity "
                "check covers. It cannot be part of the installation."
            )

    def _refuse_oversized_manifest_files(self, portable_root: Path) -> None:
        """Refuse a drive that holds a file the hash manifest cannot read (gitlab#418).

        The hash manifest is written at the end of a creation and reads every
        file matching ``_HASH_MANIFEST_PATTERNS`` in full, up to
        ``_MAX_HASH_BYTES``; a larger one stops it - by then the drive has
        been rewritten ("the drive was written, but its hash manifest could
        not be created"). Such a file is looked for before anything is
        written.

        Args:
            portable_root: The installation directory on the drive (it may
                not exist yet).

        Raises:
            USBCreationError: A file of an earlier installation, or of the
                workspace, matches a manifest pattern and is too large.
        """
        import fnmatch

        try:
            entry = os.lstat(portable_root)
        except OSError:
            return  # a new drive
        if self._is_link_like(entry) or not stat.S_ISDIR(entry.st_mode):
            return  # refused with its own message by the directory claims
        for path in self._workspace_regular_files(portable_root):
            if path.name.startswith(".") or not any(
                fnmatch.fnmatch(path.name, pattern) for pattern in self._HASH_MANIFEST_PATTERNS
            ):
                continue
            try:
                size = os.lstat(path).st_size
            except OSError:
                continue
            if size > self._MAX_HASH_BYTES:
                try:
                    shown = str(path.relative_to(portable_root))
                except ValueError:
                    shown = path.name
                raise USBCreationError(
                    f"{sanitize_for_display(shown)[:200]} on the drive is larger than "
                    f"{self._MAX_HASH_BYTES} bytes and would be part of the drive's hash "
                    "manifest, which reads its files in full. Move that file off the drive "
                    "(or rename it) and run create-usb again; nothing has been changed."
                )

    def _manifest_digest(self, path: Path, shown: str) -> str:
        """The digest a manifest records for one file (gitlab#418).

        A digest covers the first ``_MAX_HASH_BYTES`` of a file. A file that
        is handed to create-usb is refused above that size
        (:meth:`_refuse_oversized_installation_file`). One that is ALREADY on
        the drive - left by an earlier installation - is recorded as earlier
        releases recorded it, by the digest of that first part, and the
        creation says so: refusing here would leave a rewritten drive without
        its integrity file.

        Args:
            path: The file on the drive.
            shown: Its name in messages.

        Returns:
            str: The SHA-256 hex digest (of at most ``_MAX_HASH_BYTES``).

        Raises:
            OSError: The file is not a regular file (as :meth:`_sha256_file`).
        """
        digest = self._sha256_file(path)
        self._note_partial_coverage(path, shown, {})
        return digest

    @staticmethod
    def _size_differs(path: Path, recorded) -> bool:
        """Whether a listed file has another size than its manifest recorded.

        Args:
            path: The file on the drive.
            recorded: The recorded size, or None (a manifest of an earlier
                release records none: nothing to compare).

        Returns:
            bool: True only for a recorded integer that differs from the
            file's size now.
        """
        if isinstance(recorded, bool) or not isinstance(recorded, int):
            return False
        try:
            return os.lstat(path).st_size != recorded
        except OSError:
            return True

    def _note_partial_coverage(self, path: Path, shown: str, results: Dict) -> None:
        """Record a verified file whose digest covers only its first part.

        A manifest written by an earlier release (and nothing written since
        gitlab#418) can list a file larger than ``_MAX_HASH_BYTES`` by the
        digest of that first part. It verifies as it always did; the result
        says that the rest of the file is not covered.

        Args:
            path: The file on the drive.
            shown: Its name in the results.
            results: The verification results being built.
        """
        try:
            partial = os.lstat(path).st_size > self._MAX_HASH_BYTES
        except OSError:
            return
        if not partial:
            return
        results.setdefault("partially_covered_files", []).append(shown)
        message = (
            f"WARNING: {sanitize_for_display(str(shown))} is larger than "
            f"{self._MAX_HASH_BYTES} bytes: only that first part is covered by the "
            "integrity check; a change behind it would not be seen."
        )
        logger.warning(message)
        try:
            eprint(message)
        except Exception:  # nosec B110
            pass  # (stderr is gone: the log line above has to do)

    def _integrity_excluded(self, rel: str) -> bool:
        """True if the ``portable_root``-relative path is excluded from integrity
        coverage (gitlab#132 F13): the user-mutable workspace/logs subtrees, or an
        artifact that legitimately is not in the manifest (the manifest itself and
        files written after it)."""
        if rel in self._INTEGRITY_EXCLUDED_NAMES:
            return True
        first = rel.replace("\\", "/").split("/", 1)[0]
        return first in self._INTEGRITY_MUTABLE_SUBDIRS

    def _create_integrity_file(
        self,
        portable_root: Path,
        key: bytes,
        hash_config: Optional[Dict] = None,
        usb_root: Optional[Path] = None,
    ) -> Dict:
        """Create integrity verification file.

        gitlab#132 F13: records a v2 manifest that is an ALLOWLIST of every file
        in the tool tree (not a fixed set of extensions), so verification can
        detect ANY file added afterward — a planted .dll/.so/.pyd/.exe or any
        other payload — plus tampered/added root-level ``autorun.*`` files (which
        live above ``portable_root`` and are auto-executed by the OS on insert).
        The user-mutable workspace (``data/``) and ``logs/`` are excluded so that
        ordinary use — encrypting files onto the drive — does not fail
        verification.
        """
        try:
            # Allowlist: checksum EVERY file in the tool tree except the
            # user-mutable workspace/logs and the manifest artifacts.
            #
            # F26 (gitlab#242, CWE-59): enumerate with os.walk(followlinks=False)
            # and REFUSE any non-excluded symlink, so a created drive provably
            # contains no symlinks. The invariant is what lets verify treat a
            # symlink as tampering (a symlinked directory otherwise shrouds a
            # planted __pycache__/*.pyc from this allowlist). The copy step
            # preserves source symlinks (symlinks=True, gitlab#203), so without
            # this a source-tree symlink would yield either a manifest that omits
            # a directory symlink (verify then false-flags it as "added") or an
            # opaque OSError from _sha256_file's O_NOFOLLOW open on a file symlink.
            # Fail closed here so create and verify agree that portable media
            # contains no symlinks. The real source tree contains none, so this is
            # a safety net, not a functional restriction.
            checksums = {}
            sizes: Dict[str, int] = {}
            for dirpath, dirnames, filenames in os.walk(str(portable_root), followlinks=False):
                for name in list(dirnames):
                    full = os.path.join(dirpath, name)
                    rel = os.path.relpath(full, str(portable_root))
                    # islink BEFORE the exclusion prune: a symlink named like an
                    # excluded tree (e.g. data/, logs/) must still be refused, so an
                    # evil-maid cannot redirect the workspace via a symlinked data/.
                    if self._is_drive_link(full):
                        dirnames.remove(name)  # never descend a symlink
                        raise USBCreationError(
                            f"portable install contains a symlinked directory ({rel}); "
                            f"symlinks are not permitted on portable media"
                        )
                    if self._integrity_excluded(rel):
                        dirnames.remove(name)  # don't descend excluded trees
                        continue
                for name in filenames:
                    full = os.path.join(dirpath, name)
                    rel = os.path.relpath(full, str(portable_root))
                    if self._is_drive_link(full):
                        raise USBCreationError(
                            f"portable install contains a symlinked file ({rel}); "
                            f"symlinks are not permitted on portable media"
                        )
                    if self._integrity_excluded(rel):
                        continue
                    if os.path.isfile(full):
                        checksums[rel] = self._manifest_digest(Path(full), rel)
                        sizes[rel] = os.lstat(full).st_size
                    elif not os.path.isdir(full):
                        # A special file (FIFO/socket/device) is neither a legit
                        # tool file nor a directory; refuse rather than silently
                        # omit it and let verify later false-flag it as "added".
                        raise USBCreationError(
                            f"portable install contains a non-regular file ({rel}); "
                            f"only regular files are permitted on portable media"
                        )

            # F13: hash the root-level autorun files (they live at the USB root,
            # above portable_root, and the OS auto-executes them on insert).
            root_checksums = {}
            root_sizes: Dict[str, int] = {}
            if usb_root is not None:
                for name in self._ROOT_AUTORUN_NAMES:
                    autorun_path = usb_root / name
                    if autorun_path.is_file():
                        root_checksums[name] = self._manifest_digest(autorun_path, name)
                        root_sizes[name] = os.lstat(autorun_path).st_size

            # Create integrity data
            integrity_data = {
                "version": self.VERSION,
                "scan_version": self.INTEGRITY_SCAN_VERSION,  # F13
                "created_at": time.time(),
                "security_profile": self.security_profile.value,
                "checksums": checksums,
                "root_checksums": root_checksums,  # F13: root-level autorun.*
                # gitlab#418: the size of every listed file. A digest covers
                # the first _MAX_HASH_BYTES of a file; with the size recorded,
                # anything appended to (or cut from) a listed file is seen
                # whatever its length. Readers of earlier releases ignore
                # these keys; a manifest without them is verified as before.
                "sizes": sizes,
                "root_sizes": root_sizes,
                "file_count": len(checksums),
                "hash_config": hash_config,  # Store hash configuration for verification
            }

            # Encrypt integrity data
            integrity_json = json.dumps(integrity_data, separators=(",", ":")).encode("utf-8")

            cipher = AESGCM(key)
            nonce = os.urandom(self.NONCE_LENGTH)
            encrypted_integrity = cipher.encrypt(nonce, integrity_json, None)

            # Write integrity file
            integrity_path = portable_root / self.INTEGRITY_FILE
            self._write_drive_file(integrity_path, nonce + encrypted_integrity)

            return {
                "created": True,
                "files_verified": len(checksums),
                "path": self.INTEGRITY_FILE,
            }

        except Exception as e:
            raise USBCreationError(f"Failed to create integrity file: {e}")

    def _read_integrity_blob(self, integrity_path: Path) -> bytes:
        """Read ``.integrity`` from the drive as a bounded regular file (gitlab#395).

        Args:
            integrity_path: The installation's ``.integrity``.

        Returns:
            The sealed blob.

        Raises:
            FileNotFoundError: There is no such file.
            USBCreationError: The name is a link, a FIFO, a device, a
                directory or larger than ``_MAX_INTEGRITY_BYTES``.
        """
        blob = self._read_drive_file(integrity_path, self._MAX_INTEGRITY_BYTES, "integrity file")
        if blob is None:
            raise FileNotFoundError(str(integrity_path))
        return blob

    def _authenticated_security_profile(
        self, portable_root: Path, key: bytes
    ) -> Optional["USBSecurityProfile"]:
        """Decrypt ``.integrity`` with ``key`` and return the profile it records (gitlab#368).

        The file is AES-GCM sealed under the real workspace key, so a key derived
        from a tampered (lowered) profile fails to authenticate here. Returns
        None for a legacy integrity file without the field.

        Raises:
            Exception: Any read/decrypt/parse failure (the caller refuses).
        """
        integrity_path = portable_root / self.INTEGRITY_FILE
        encrypted_data = self._read_integrity_blob(integrity_path)
        nonce = encrypted_data[: self.NONCE_LENGTH]
        ciphertext = encrypted_data[self.NONCE_LENGTH :]
        decrypted = AESGCM(key).decrypt(nonce, ciphertext, None)
        integrity_data = json.loads(decrypted.decode("utf-8"))
        value = integrity_data.get("security_profile") if isinstance(integrity_data, dict) else None
        if value is None:
            return None
        try:
            return USBSecurityProfile(value)
        except (ValueError, TypeError):
            # gitlab#381: the key opened .integrity, so the password is right
            # and nothing was tampered with; the drive merely names a profile
            # this version does not have. The value is not echoed.
            raise USBCreationError(
                "the drive was sealed with a security profile this version does not "
                "know; open it with the version of the tool that created it"
            ) from None

    def _verify_integrity_file(
        self, portable_root: Path, key: bytes, usb_root: Optional[Path] = None
    ) -> Dict:
        """Verify integrity file and check for tampering.

        gitlab#132 F13: for v2 manifests, this is an ALLOWLIST check — it flags
        ANY file present in the tool tree that is not in the recorded manifest
        (a planted binary/script of any type), plus tampered/added/removed
        root-level ``autorun.*`` files, while excluding the user-mutable
        workspace (``data/``) and ``logs/``. v1 manifests (drives created before
        this fix) carry no scan_version and are verified exactly as before
        (listed files only), so existing drives keep working.
        """
        try:
            integrity_path = portable_root / self.INTEGRITY_FILE

            # Bounded, no-follow, non-blocking (gitlab#132 / gitlab#395).
            encrypted_data = self._read_integrity_blob(integrity_path)

            # Extract nonce and decrypt
            nonce = encrypted_data[: self.NONCE_LENGTH]
            ciphertext = encrypted_data[self.NONCE_LENGTH :]

            cipher = AESGCM(key)
            decrypted_data = cipher.decrypt(nonce, ciphertext, None)

            # Parse integrity data
            integrity_data = json.loads(decrypted_data.decode("utf-8"))
            stored_checksums = integrity_data["checksums"]
            # scan_version 1 (or absent) => legacy manifest; skip added/autorun
            # detection so pre-fix drives verify exactly as they did before.
            scan_version = integrity_data.get("scan_version", 1)
            root_checksums = integrity_data.get("root_checksums", {})
            # gitlab#418: recorded by this release on; absent on older drives
            recorded_sizes = integrity_data.get("sizes")
            if not isinstance(recorded_sizes, dict):
                recorded_sizes = {}
            recorded_root_sizes = integrity_data.get("root_sizes")
            if not isinstance(recorded_root_sizes, dict):
                recorded_root_sizes = {}

            # Verify current checksums
            verification_results = {
                "verified_files": 0,
                "failed_files": 0,
                "missing_files": 0,
                "added_files": 0,  # F13
                "tampered_files": [],
                "missing_file_list": [],
                "added_file_list": [],  # F13
                # gitlab#418: files larger than the part a digest covers
                "partially_covered_files": [],
            }

            for file_path, expected_hash in stored_checksums.items():
                full_path = portable_root / file_path

                if not full_path.exists():
                    verification_results["missing_files"] += 1
                    verification_results["missing_file_list"].append(file_path)
                    continue

                try:
                    current_hash = self._sha256_file(full_path)
                    if self._size_differs(full_path, recorded_sizes.get(file_path)):
                        current_hash = None  # a change of size is a change
                except OSError:
                    # A listed name that is no longer a regular file -- a
                    # planted FIFO, a directory, a symlink out of the drive --
                    # is a substitution, so it IS tampering (gitlab#202).
                    verification_results["failed_files"] += 1
                    verification_results["tampered_files"].append(file_path)
                    continue

                if current_hash == expected_hash:
                    verification_results["verified_files"] += 1
                    self._note_partial_coverage(full_path, file_path, verification_results)
                else:
                    verification_results["failed_files"] += 1
                    verification_results["tampered_files"].append(file_path)

            # F13: root-level autorun.* — verify the recorded ones and flag any
            # autorun file that was tampered, removed, or newly added.
            if usb_root is not None and scan_version >= 2:
                for name, expected_hash in root_checksums.items():
                    autorun_path = usb_root / name
                    if not autorun_path.is_file():
                        verification_results["missing_files"] += 1
                        verification_results["missing_file_list"].append(name)
                        continue
                    try:
                        autorun_hash = self._sha256_file(autorun_path)
                        if self._size_differs(autorun_path, recorded_root_sizes.get(name)):
                            autorun_hash = None
                    except OSError:
                        autorun_hash = None
                    if autorun_hash == expected_hash:
                        verification_results["verified_files"] += 1
                        self._note_partial_coverage(autorun_path, name, verification_results)
                    else:
                        verification_results["failed_files"] += 1
                        verification_results["tampered_files"].append(name)
                for name in self._ROOT_AUTORUN_NAMES:
                    if (usb_root / name).is_file() and name not in root_checksums:
                        verification_results["added_files"] += 1
                        verification_results["added_file_list"].append(name)

            # F13: ALLOWLIST — flag any file present in the tool tree that is not
            # in the recorded manifest (a planted binary/script of ANY type),
            # excluding the user-mutable workspace/logs and the manifest
            # artifacts. This is the counterpart of the allowlist recorded at
            # creation, so a wrong file type cannot slip past a fixed extension
            # list.
            if scan_version >= 2:
                # F26 (gitlab#242, CWE-59): enumerate with os.walk(followlinks=
                # False), NOT rglob("*"). rglob silently does not descend a
                # symlinked directory, so an evil-maid attacker could replace a
                # tool-tree directory with a symlink to a copy holding the same
                # files plus a planted __pycache__/*.pyc (which CPython loads in
                # preference to the clean .py); the listed files hashed clean
                # through the symlink, the planted file was never enumerated,
                # added_files stayed 0, and verify reported PASSED. A legitimate
                # portable install contains no symlinks, so ANY symlinked path
                # component is treated as tampering here.
                for dirpath, dirnames, filenames in os.walk(str(portable_root), followlinks=False):
                    for name in list(dirnames):
                        full = os.path.join(dirpath, name)
                        rel = os.path.relpath(full, str(portable_root))
                        # islink BEFORE the exclusion prune: a symlink named like
                        # an excluded tree (e.g. data/, logs/) is still tampering
                        # (an evil-maid redirecting the workspace), so flag it.
                        if self._is_drive_link(full):
                            # A symlinked directory: os.walk won't (and must not)
                            # descend it; flag it and stop it being descended.
                            verification_results["added_files"] += 1
                            verification_results["added_file_list"].append(rel)
                            dirnames.remove(name)
                            continue
                        if self._integrity_excluded(rel):
                            dirnames.remove(name)  # don't descend excluded trees
                            continue
                    for name in filenames:
                        full = os.path.join(dirpath, name)
                        rel = os.path.relpath(full, str(portable_root))
                        if self._is_drive_link(full):
                            # A symlinked file (its target is outside the manifest).
                            verification_results["added_files"] += 1
                            verification_results["added_file_list"].append(rel)
                        elif self._integrity_excluded(rel):
                            # Manifest artifacts / user-mutable workspace files:
                            # excluded from the allowlist. Checked AFTER islink so a
                            # symlink wearing an excluded name is still flagged.
                            continue
                        elif os.path.isfile(full):
                            if rel not in stored_checksums:
                                verification_results["added_files"] += 1
                                verification_results["added_file_list"].append(rel)
                        elif not os.path.isdir(full):
                            # A special file (FIFO/socket/device) planted on the
                            # drive is neither a legit tool file nor a directory.
                            verification_results["added_files"] += 1
                            verification_results["added_file_list"].append(rel)

            # gitlab#418: the workspace below data/ is the user's and is not
            # walked, but a LINK at one of the two names decrypted data is
            # written to redirects that data off the drive. Flag it (the names
            # are examined, never descended).
            for _output_name in self._WORKSPACE_OUTPUT_DIRS:
                _output_rel = os.path.join(self.DATA_DIR, _output_name)
                if self._is_drive_link(os.path.join(str(portable_root), _output_rel)):
                    if _output_rel not in verification_results["added_file_list"]:
                        verification_results["added_files"] += 1
                        verification_results["added_file_list"].append(_output_rel)

            # Overall verification status
            verification_results["integrity_ok"] = (
                verification_results["failed_files"] == 0
                and verification_results["missing_files"] == 0
                and verification_results["added_files"] == 0  # F13
            )
            # gitlab#419: the verdict above stays what it was; this says in
            # one member whether it speaks for the whole of every file. False
            # when a listed file is larger than the part a digest covers
            # (see partially_covered_files): a reader of the document must
            # not take integrity_ok for "fully verified" then.
            verification_results["fully_covered"] = not verification_results[
                "partially_covered_files"
            ]

            verification_results["created_at"] = integrity_data["created_at"]
            verification_results["original_file_count"] = integrity_data["file_count"]

            return verification_results

        except Exception as e:
            raise USBCreationError(f"Failed to verify integrity: {e}")

    def _is_removable_drive(self, path: Path) -> bool:
        """Check if path is likely a removable drive (best effort)"""
        try:
            # This is a basic check - in production you might want more sophisticated detection
            path_str = str(path).lower()

            # Windows drive letters
            if platform.system() == "Windows":
                return len(path_str) <= 3 and ":" in path_str

            # Unix-like systems - check for common removable mount points
            removable_patterns = ["/media/", "/mnt/", "/Volumes/"]
            return any(pattern in path_str for pattern in removable_patterns)

        except Exception:
            return False  # When in doubt, proceed anyway

    def _store_hash_config_metadata(self, config_dir: Path, hash_config: Dict) -> None:
        """Store hash_config in a separate metadata file"""
        try:
            metadata_file = config_dir / "hash_config.json"
            self._write_drive_file(
                metadata_file, json.dumps(hash_config, indent=2).encode("utf-8"), mode=0o644
            )
        except Exception as e:
            logger.warning(f"Failed to store hash_config metadata: {e}")

    def _read_hash_config_from_integrity(
        self, portable_root: Path, password: str
    ) -> Optional[Dict]:
        """
        Try to read hash_config from metadata files.

        First tries to read from the separate hash_config.json file,
        then falls back to trying to decrypt the integrity file with PBKDF2.
        """
        try:
            # First, try to read from the separate metadata file
            config_dir = portable_root / self.CONFIG_DIR
            metadata_file = config_dir / "hash_config.json"

            # lexists: a link at the name is refused by the reader, not
            # looked through (gitlab#395)
            if os.path.lexists(metadata_file):
                # Bounded read, then validate: this file is unauthenticated
                # and on the drive under examination, and its contents set
                # the KDF work factor before any integrity check runs
                # (gitlab#200). An uncapped json.load OOMs on a planted
                # multi-GB file before parsing even finishes. gitlab#395: a
                # symbolic link is not followed and a FIFO does not block.
                try:
                    blob = self._read_drive_file(
                        metadata_file, self._MAX_HASH_CONFIG_BYTES, "hash_config.json"
                    )
                except USBCreationError:
                    logger.warning(
                        "Ignoring hash_config.json on the drive: not a regular file, or "
                        f"larger than {self._MAX_HASH_CONFIG_BYTES} bytes"
                    )
                    return None
                if blob is None:  # removed between the two calls
                    return None
                try:
                    hash_config = json.loads(blob.decode("utf-8"))
                except ValueError:
                    logger.warning("Ignoring hash_config.json on the drive: not valid JSON")
                    return None
                validated = self._validated_drive_hash_config(hash_config)
                if validated is None:
                    logger.warning(
                        "Ignoring hash_config.json on the drive: unrecognised or "
                        "out-of-range key-derivation parameters"
                    )
                    return None
                logger.debug("Successfully read hash_config from metadata file")
                return validated

            # Fallback: try to decrypt integrity file with PBKDF2 (for backwards compatibility)
            integrity_path = portable_root / self.INTEGRITY_FILE
            # lexists: a link at the name is refused by the reader below, not
            # looked through (gitlab#395)
            if not os.path.lexists(integrity_path):
                return None

            # Try to decrypt with PBKDF2 (fallback method)
            secure_password = SecureBytes(password_to_bytes(password))  # gitlab#360
            pbkdf2_key = None
            try:
                salt = self._load_or_create_salt(portable_root, create=False)
                pbkdf2_key = self._derive_key_pbkdf2_fallback(secure_password, salt)

                # Bounded, no-follow, non-blocking (gitlab#132 / gitlab#395).
                encrypted_data = self._read_integrity_blob(integrity_path)

                # Extract nonce and decrypt
                nonce = encrypted_data[: self.NONCE_LENGTH]
                ciphertext = encrypted_data[self.NONCE_LENGTH :]

                cipher = AESGCM(pbkdf2_key)  # no bytes() copy (gitlab#398)
                try:
                    decrypted_data = cipher.decrypt(nonce, ciphertext, None)
                    integrity_data = json.loads(decrypted_data.decode("utf-8"))
                except Exception:
                    # PBKDF2 decryption failed, so complex hashing was likely
                    # used; the caller has to supply the hash_config.
                    return None

                # This blob IS authenticated (AES-GCM under the
                # password-derived key), unlike the plaintext
                # hash_config.json handled above, so it needs no allowlist.
                hash_config = integrity_data.get("hash_config")
                if hash_config:
                    logger.debug("Successfully read hash_config from integrity file")
                return hash_config
            finally:
                # finally, not per-branch (gitlab#201): a raise between
                # deriving the key and the decrypt attempt -- a missing salt
                # file, an unreadable .integrity -- used to leave both
                # resident via the outer handler.
                if pbkdf2_key is not None:
                    secure_memzero(pbkdf2_key)
                secure_memzero(secure_password)

        except Exception as e:
            logger.debug(f"Failed to read hash_config from metadata: {e}")
            return None

    def _create_transparent_encryption_helpers(
        self,
        portable_root: Path,
        hash_config: Optional[Dict] = None,
        algorithm: str = "fernet",
    ) -> None:
        """Create unified helper script for encryption/decryption"""
        try:
            # Create a single unified portable script
            crypt_script = portable_root / "crypt.py"

            # Python script - unified CLI wrapper
            # A plain string, not an f-string (unlike 1.5.x): braces are written as they
            # must appear in the generated script (gitlab#395: doubled ones printed the
            # expression text instead of its value).
            crypt_code = '''#!/usr/bin/env python3
"""
Portable USB Crypto Helper
Unified wrapper around the main CLI with USB workspace integration
"""
import sys
import os
import subprocess
import tempfile
from pathlib import Path

# No bytecode on the removable media (gitlab#243): __pycache__/*.pyc written
# by first use sit outside the v2 integrity manifest, so every later
# verify-usb would report integrity_ok=False — a false positive that trains
# users to ignore the evil-maid signal the manifest exists to give. Suppress
# for this process (the bundled-library imports below) and, via the
# environment, for every CLI subprocess this wrapper spawns.
sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

# The bundled library ships next to this file (gitlab#361): make it importable
# for every command, not only the workspace ones, so the staging-plaintext
# shred below can always run on a machine without openssl_encrypt installed.
_LIB_DIR = Path(__file__).parent / "openssl_encrypt_lib"
if str(_LIB_DIR) not in sys.path:
    sys.path.insert(0, str(_LIB_DIR))


def eprint(*args, **kwargs):
    """Local, not imported: this file runs as a standalone script on the
    drive, so `from ..crypt_utils import eprint` raised ImportError on the
    first run (gitlab#206)."""
    kwargs.setdefault("file", sys.stderr)
    print(*args, **kwargs)


def _load_workspace_key(script_dir):
    """Re-derive the AES-256 workspace key from the master password plus the
    drive's stored salt and hash_config, using the bundled library. The
    password comes from CRYPT_PASSWORD or an interactive prompt -- never from
    the command line, where it would be visible in the process list.

    Returns (creator, key) where key is a bytearray the caller MUST wipe with
    secure_memzero when done."""
    import getpass
    import json as _json

    lib_dir = script_dir / "openssl_encrypt_lib"
    if str(lib_dir) not in sys.path:
        sys.path.insert(0, str(lib_dir))
    from openssl_encrypt.modules.portable_media.usb_creator import (
        USBDriveCreator,
        USBSecurityProfile,
        resolve_recorded_security_profile,
    )
    from openssl_encrypt.modules.secure_memory import SecureBytes, secure_memzero

    password = os.environ.get("CRYPT_PASSWORD")
    if not password:
        password = prompt_password("USB master password: ")
    if not password:
        eprint("No password provided.")
        sys.exit(1)

    # Honor the drive's recorded security profile so a PBKDF2-fallback drive
    # (hash_config absent) re-derives the same key it was sealed with.
    # The marker is on an untrusted drive: bounded, validated read (gitlab#362).
    profile = resolve_recorded_security_profile(script_dir) or USBSecurityProfile.STANDARD
    creator = USBDriveCreator(profile)

    try:
        salt = creator._load_or_create_salt(script_dir, create=False)
    except Exception as exc:  # a link, FIFO or oversized file at config/salt.bin
        eprint(f"Cannot use this drive's salt: {exc}")
        sys.exit(1)

    # The drive is untrusted (evil-maid model): bound the read and validate the
    # stored hash_config before it can drive KDF work, exactly as the integrity
    # verifier does -- otherwise a tampered config/hash_config.json could OOM us
    # or force attacker-chosen KDF cost on seal/unlock.
    hash_config = None
    hc_path = script_dir / "config" / "hash_config.json"
    try:
        # a link is not followed, a FIFO does not block, the size is bounded
        blob = creator._read_drive_file(hc_path, creator._MAX_HASH_CONFIG_BYTES, "hash_config.json")
    except Exception:
        eprint(
            "Refusing config/hash_config.json on the drive: not a regular file, or too large."
        )
        sys.exit(1)
    try:
        if blob is not None:
            hash_config = creator._validated_drive_hash_config(_json.loads(blob.decode("utf-8")))
    except Exception:
        hash_config = None

    # surrogateescape: the same bytes the CLI derives; never a strict encode whose
    # error would echo a password byte (gitlab#360)
    from openssl_encrypt.modules.crypt_utils import password_to_bytes

    try:
        secure_pw = SecureBytes(password_to_bytes(password))
    except ValueError as e:
        eprint(str(e))
        sys.exit(1)
    try:
        # opening=True: an existing drive keeps opening the way it always did
        key = creator._derive_encryption_key(secure_pw, hash_config, salt, opening=True)
    except Exception as e:
        # the key derivation failed for good: say so, no traceback
        eprint("Refusing: %s" % e)
        sys.exit(1)
    finally:
        del secure_pw
    # gitlab#368: this helper never runs the integrity verifier, and the
    # profile marker data/.workspace sits in the integrity-excluded subtree.
    # An evil maid who lowers the recorded profile and removes
    # config/hash_config.json (which IS in the manifest, but is not checked
    # here) makes the next seal derive at the weaker PBKDF2 fallback. So the
    # derived key must open .integrity, which was sealed under the real key.
    try:
        sealed_profile = creator._authenticated_security_profile(script_dir, key)
    except (FileNotFoundError, IsADirectoryError):
        try:
            secure_memzero(key)
        except Exception:
            pass
        eprint(
            "Refusing: this drive has no .integrity file, so the workspace key cannot be "
            "verified. Restore .integrity from a trusted copy of the drive."
        )
        sys.exit(1)
    except Exception as e:
        try:
            secure_memzero(key)
        except Exception:
            pass
        if type(e).__name__ == "USBCreationError":
            # the reader's refusal: a link, FIFO, directory or oversized file
            eprint("Refusing: %s" % e)
            sys.exit(1)
        eprint(
            "Refusing: the derived key does not open .integrity. Check the password first; "
            "if it is right, the drive's recorded profile or hash_config were tampered "
            "with (%s)." % type(e).__name__
        )
        sys.exit(1)
    if sealed_profile is not None and sealed_profile != profile:
        # The key is proven, so the profile sealed inside .integrity is the
        # trustworthy one; the unauthenticated marker is merely wrong (lost,
        # restored from an old copy, edited). Adopt the sealed profile and say
        # so -- refusing here would lock a legitimate user out of a vault
        # whose key already authenticated (review of gitlab#368).
        eprint(
            "WARNING: data/.workspace records the '%s' profile but the drive was sealed "
            "with '%s'; the sealed value is authoritative (the key itself came from the "
            "stored hash_config). Restore data/.workspace from a trusted copy."
            % (profile.value, sealed_profile.value)
        )
        # NOTE: the key is already derived; creator.security_profile must not
        # feed another derivation in this helper's lifetime
        creator = USBDriveCreator(sealed_profile)
    return creator, key


def _normalise_output_args(args):
    """Rewrite --output=PATH / -o=PATH into the two-token form."""
    out = []
    for index, a in enumerate(args):
        if a == "--":  # everything after the terminator is positional
            out.extend(args[index:])
            break
        if a.startswith("--output=") or a.startswith("-o="):
            out.extend(["-o", a.split("=", 1)[1]])
        elif a.startswith("-o") and len(a) > 2 and not a.startswith("--"):
            out.extend(["-o", a[2:]])  # attached short-option value: -oPATH
        else:
            out.append(a)
    return out


def _workspace_link_refusal(path):
    eprint(
        "ERROR: %r on the drive is a symbolic link or junction, or not a directory; "
        "refusing to write decrypted data through it. Decrypted data is only written to "
        "a real directory on the drive: remove the link (it is not part of the "
        "installation) and run the command again." % (str(path),)
    )
    sys.exit(1)


def _claim_workspace_dir(path):
    """Create a directory for decrypted data, or accept an existing real one.

    A link planted at this name would send the decrypted data wherever it
    points, off the drive (verify-usb does not walk data/)."""
    import stat as _stat

    path = Path(path)
    try:
        # owner-only; an existing directory keeps the mode it has
        os.mkdir(str(path), 0o700)  # never follows a link in the final component
    except FileExistsError:
        pass
    try:
        entry = os.lstat(str(path))
    except OSError:
        _workspace_link_refusal(path)
    reparse = getattr(entry, "st_file_attributes", 0) & 0x400
    if _stat.S_ISLNK(entry.st_mode) or reparse or not _stat.S_ISDIR(entry.st_mode):
        _workspace_link_refusal(path)


def _claim_workspace_output(base_dir, relative):
    """The path of a relative decrypt output below base_dir, links refused.

    base_dir and every directory of the relative name are claimed as real
    directories; the file itself is written by the tool, which does not
    follow a link at the output name."""
    base_dir = Path(base_dir)
    text = str(relative)
    parts = [p for p in text.replace(os.sep, "/").split("/") if p not in ("", ".")]
    # checked before anything is created: no "..", no drive or stream form
    # ("C:name", "name:stream"), no NUL - a name that is not a plain relative path
    if (
        not parts
        or ".." in parts
        or "\\x00" in text
        or os.path.splitdrive(text)[0]
        or any(":" in p for p in parts)
    ):
        eprint("ERROR: the output name %r is not a plain name inside the drive's workspace." % (text,))
        sys.exit(1)
    _claim_workspace_dir(base_dir)
    current = base_dir
    for part in parts[:-1]:
        current = current / part
        _claim_workspace_dir(current)
    return str(current / parts[-1])


def run_unlock(script_dir, workspace_dir):
    """Decrypt data/workspace.vault into data/unlocked/ for editing."""
    creator, key = _load_workspace_key(script_dir)
    from openssl_encrypt.modules.secure_memory import secure_memzero

    try:
        vault_path = workspace_dir / "workspace.vault"
        if not vault_path.exists():
            eprint("No workspace.vault found in data/. Nothing to unlock.")
            sys.exit(1)
        unlocked = workspace_dir / "unlocked"
        # said here in plain words; the library refuses the same link again
        _claim_workspace_dir(unlocked)
        n = creator._unlock_workspace_vault(vault_path, unlocked, key)
        eprint("Unlocked %d file(s) into %s" % (n, unlocked))
        eprint("Edit them, then run 'python crypt.py seal' to re-encrypt.")
    finally:
        try:
            secure_memzero(key)
        except Exception:
            pass


def run_seal(script_dir, workspace_dir):
    """Re-encrypt data/unlocked/ into data/workspace.vault and drop plaintext.

    Note: this is a plain delete of the loose plaintext, not a secure wipe;
    on wear-levelled flash media a secure erase is not achievable from
    userspace anyway."""
    import shutil as _shutil

    creator, key = _load_workspace_key(script_dir)
    from openssl_encrypt.modules.secure_memory import secure_memzero

    try:
        vault_path = workspace_dir / "workspace.vault"
        unlocked = workspace_dir / "unlocked"
        if not unlocked.is_dir():
            eprint("Nothing to seal: no data/unlocked/ directory. Run 'unlock' first.")
            sys.exit(1)
        # exactly the sealed files are removed, not the whole directory
        n, left = creator._seal_and_clear(unlocked, vault_path, key)
        if getattr(creator, "seal_unconfirmed", False):
            # said in full by the library: the drive did not confirm the vault
            eprint("Sealed %d file(s) into %s; the loose files were kept." % (n, vault_path.name))
            return
        eprint("Sealed %d file(s) into %s and removed the loose plaintext." % (n, vault_path.name))
        if left:
            eprint(
                "%d entry(ies) in data/unlocked were not sealed (created or changed during "
                "the seal, or no regular files) and were left where they are." % left
            )
    finally:
        try:
            secure_memzero(key)
        except Exception:
            pass


def show_help():
    eprint("Usage: python crypt.py <encrypt|decrypt|seal|unlock> [options...]")
    eprint("")
    eprint("Unified crypto wrapper with automatic USB workspace handling")
    eprint("Supports all OpenSSL Encrypt CLI arguments")
    eprint("")
    eprint("ENCRYPT:")
    eprint("  python crypt.py encrypt -i <file> [options...]")
    eprint("  → Automatically saves to USB workspace as <file>.enc")
    eprint("")
    eprint("DECRYPT:")
    eprint("  python crypt.py decrypt -i <file> [options...]")
    eprint("  → Smart workspace file resolution, outputs to stdout by default")
    eprint("  → Use -o <file> to save to data/decrypted/ (relative paths)")
    eprint("  → Use -o /absolute/path to save anywhere")
    eprint("")
    eprint("SEALED WORKSPACE (encrypt the whole data/ workspace at rest):")
    eprint("  python crypt.py unlock   → decrypt data/workspace.vault to data/unlocked/")
    eprint("  python crypt.py seal     → re-encrypt data/unlocked/ into the vault,")
    eprint("                             then delete the loose plaintext")
    eprint("  Loose files in data/ are NOT encrypted until you seal them.")
    eprint("")
    eprint("PASSWORD:")
    eprint("  You will be prompted, or set CRYPT_PASSWORD in the environment.")
    eprint("  Do NOT pass it as an argument: every other user on the machine")
    eprint("  can read the command line, and your shell records it in history.")
    eprint("")
    eprint("Examples:")
    eprint("  python crypt.py encrypt -i document.pdf")
    eprint("  python crypt.py encrypt -i document.pdf --algorithm aes-gcm-siv")
    eprint("  python crypt.py decrypt -i document.pdf.enc")
    eprint("  python crypt.py decrypt -i document.pdf.enc -o recovered.pdf")
    eprint("    → Saves to: data/decrypted/recovered.pdf")
    eprint("  python crypt.py decrypt -i document.pdf.enc --verbose")

def main():
    if len(sys.argv) < 2 or sys.argv[1] not in ['encrypt', 'decrypt', 'seal', 'unlock']:
        show_help()
        sys.exit(1)

    operation = sys.argv[1]
    args = sys.argv[2:]  # All remaining arguments

    try:
        # Set up paths
        script_dir = Path(__file__).parent
        lib_dir = script_dir / "openssl_encrypt_lib"
        workspace_dir = script_dir / "data"
        # a link at data/ itself would redirect everything below it
        _claim_workspace_dir(workspace_dir)

        # Sealed-workspace commands operate on the vault directly (no CLI call).
        if operation in ("seal", "unlock"):
            if operation == "seal":
                run_seal(script_dir, workspace_dir)
            else:
                run_unlock(script_dir, workspace_dir)
            return

        # Build base CLI command
        cli_path = lib_dir / "openssl_encrypt" / "crypt.py"
        cmd = [sys.executable, str(cli_path), operation]
        # gitlab#361: --output=PATH / -o=PATH are the same flag; normalise so the
        # scans below see one shape and never mis-route plaintext or ciphertext
        args = _normalise_output_args(args)

        if operation == "encrypt":
            # For encryption, handle workspace output automatically
            # Parse args to find -i and potentially modify -o
            modified_args = []
            i = 0
            input_file = None
            output_specified = False

            while i < len(args):
                if args[i] == "-i" and i + 1 < len(args):
                    input_file = args[i + 1]
                    modified_args.extend([args[i], args[i + 1]])
                    i += 2
                elif args[i] in ("-o", "--output") and i + 1 < len(args):
                    # User specified output, keep it
                    modified_args.extend([args[i], args[i + 1]])
                    output_specified = True
                    i += 2
                else:
                    modified_args.append(args[i])
                    i += 1

            # If no output specified, auto-generate workspace output
            if not output_specified and input_file:
                output_file = workspace_dir / (Path(input_file).name + ".enc")
                modified_args.extend(["-o", str(output_file)])
                eprint(f"🔒 Encrypting {Path(input_file).name} to USB workspace...")

            cmd.extend(modified_args)

        elif operation == "decrypt":
            # For decryption, handle smart workspace file resolution and output paths
            modified_args = []
            i = 0
            input_file = None
            output_to_stdout = True
            output_file = None

            while i < len(args):
                if args[i] == "-i" and i + 1 < len(args):
                    input_file = args[i + 1]

                    # Smart workspace file resolution
                    if not input_file.startswith('/') and not Path(input_file).is_absolute():
                        workspace_file = workspace_dir / input_file
                        if workspace_file.exists():
                            input_file = str(workspace_file)
                            eprint(
                                f"📁 Using file from USB workspace: "
                                f"{sanitize_for_display(str(input_file))}"
                            )

                    modified_args.extend([args[i], input_file])
                    i += 2
                elif args[i] in ("-o", "--output"):
                    output_to_stdout = False
                    if i + 1 < len(args):
                        output_file = args[i + 1]

                        # Handle output path - if relative, put in data/decrypted/
                        if not output_file.startswith('/') and not Path(output_file).is_absolute():
                            output_file = _claim_workspace_output(workspace_dir / "decrypted", output_file)
                            eprint(f"💾 Saving decrypted file to: {Path(output_file).relative_to(script_dir)}")

                        modified_args.extend([args[i], output_file])
                        i += 2
                    else:
                        modified_args.append(args[i])
                        i += 1
                else:
                    modified_args.append(args[i])
                    i += 1

            # If outputting to stdout, use temp file
            if output_to_stdout:
                # gitlab#361: the plaintext staging file lives in a private directory
                # on the drive's own workspace (not the host's temp dir), is never
                # pre-created (so the CLI can claim the output path itself), and is
                # removed on every exit below.
                import shutil as _shutil
                temp_dir = tempfile.mkdtemp(prefix=".decrypt-", dir=str(workspace_dir))
                temp_output = os.path.join(temp_dir, "plaintext")
                modified_args.extend(["-o", temp_output])

                eprint(f"🔓 Decrypting {Path(input_file).name if input_file else 'file'}...")

                cmd.extend(modified_args)

                try:
                    result = subprocess.run(cmd, capture_output=True, text=True, cwd=str(lib_dir))
                    if result.returncode == 0:
                        # gitlab#361: plaintext goes to stdout, binary-safe, streamed;
                        # eprint() is stderr and is for status lines only.
                        with open(temp_output, 'rb') as f:
                            _shutil.copyfileobj(f, sys.stdout.buffer)
                        sys.stdout.buffer.flush()

                        eprint("\\n✓ File decrypted successfully")
                    else:
                        eprint("✗ Decryption failed")
                        if result.stderr.strip():
                            eprint(result.stderr)
                        sys.exit(1)
                finally:
                    # Clean up the staging file and its private directory
                    # the staging file is plaintext on removable media: shred, not unlink
                    try:
                        from openssl_encrypt.modules.crypt_utils import secure_shred_file

                        if os.path.exists(temp_output) and not secure_shred_file(
                            temp_output, passes=1, quiet=True
                        ):
                            eprint("Warning: could not shred the staging plaintext file")
                    except Exception as e:
                        eprint("Warning: could not shred the staging plaintext file: %s" % e)
                    try:
                        os.unlink(temp_output)
                    except Exception:
                        pass
                    try:
                        os.rmdir(temp_dir)
                    except Exception:
                        pass
                return
            else:
                if input_file:
                    eprint(f"🔓 Decrypting {Path(input_file).name}...")
                cmd.extend(modified_args)

        # Run the CLI command
        result = subprocess.run(cmd, capture_output=True, text=True, cwd=str(lib_dir))

        if result.returncode == 0:
            if operation == "encrypt":
                # Extract output filename from CLI output if possible
                output_name = "encrypted file"
                if "Writing encrypted file:" in result.stdout:
                    try:
                        output_name = Path(result.stdout.split("Writing encrypted file: ")[1].split("\\n")[0]).name
                    except:
                        pass
                eprint(f"✓ File encrypted to: {output_name}")
            elif operation == "decrypt":
                eprint("✓ File decrypted successfully")

            if result.stdout.strip():
                eprint(result.stdout)
        else:
            eprint(f"✗ {operation.title()} failed")
            if result.stderr.strip():
                eprint(result.stderr)
            sys.exit(1)

    except Exception as e:
        eprint(f"✗ {operation.title()} failed: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
'''

            self._write_drive_file(crypt_script, crypt_code.encode("utf-8"), mode=0o755)

            # Create convenience batch files for Windows
            if platform.system() == "Windows":
                encrypt_bat = portable_root / "encrypt_file.bat"
                decrypt_bat = portable_root / "decrypt_file.bat"

                # Real newlines: these were written from a non-raw string
                # containing a literal backslash-n, so each file was one
                # unusable line (gitlab#206). The password is no longer taken
                # as an argument -- %2 put the master password in the process
                # list and the command history.
                for bat_path, action in ((encrypt_bat, "encrypt"), (decrypt_bat, "decrypt")):
                    self._write_drive_file(
                        bat_path,
                        (
                            "@echo off\r\n"
                            f"python crypt.py {action} -i %1 %2 %3 %4 %5 %6 %7 %8 %9\r\n"
                            "pause\r\n"
                        ).encode("utf-8"),
                        mode=0o644,
                    )

            logger.debug("Created transparent encryption helper scripts")

        except Exception as e:
            logger.warning(f"Failed to create encryption helpers: {e}")

    def _cleanup_temp_files(self):
        """Clean up temporary files"""
        for temp_file in self.temp_files:
            try:
                if os.path.exists(temp_file):
                    os.remove(temp_file)
            except Exception as e:
                logger.warning(f"Failed to cleanup temp file {temp_file}: {e}")

        self.temp_files.clear()

    @staticmethod
    def _is_link_like(entry) -> bool:
        """Whether an ``lstat`` result is a link of any kind.

        gitlab#391: on Windows a directory junction (and any other reparse
        point) is a directory to ``S_ISLNK`` / ``os.path.islink`` but
        redirects every access below it just like a symbolic link. ``lstat``
        reports it in ``st_file_attributes`` / ``st_reparse_tag``, which only
        exist on Windows.

        Args:
            entry: An ``os.lstat`` result.

        Returns:
            bool: True for a symbolic link or a reparse point.
        """
        if stat.S_ISLNK(entry.st_mode):
            return True
        reparse_point = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        if not getattr(entry, "st_file_attributes", 0) & reparse_point:
            return False
        # Only reparse points that stand for another path (the "name
        # surrogate" bit: symbolic links, junctions / mount points) are
        # links. Cloud placeholders, deduplicated or compressed files carry
        # other tags and are ordinary files. Without a tag, assume a link.
        tag = getattr(entry, "st_reparse_tag", None)
        return True if tag is None else bool(tag & 0x20000000)

    @classmethod
    def _is_drive_link(cls, path) -> bool:
        """``os.path.islink`` that also sees Windows reparse points (junctions).

        Args:
            path: A path on the drive.

        Returns:
            bool: True when the final component is a link of any kind; False
            when it is not, or cannot be examined (as ``os.path.islink``).
        """
        try:
            return cls._is_link_like(os.lstat(path))
        except (OSError, ValueError):
            return False

    @classmethod
    def _refuse_linked_directory(cls, path: Path) -> None:
        """Refuse a drive directory name that is a symbolic link or not a directory.

        gitlab#390: ``mkdir(exist_ok=True)`` and every write below it follow a
        link planted under one of the installation's directory names, which
        puts the whole installation (or its bundled library) wherever the
        link points. A name that does not exist yet is fine.

        This is a check of what is on the drive when creation starts; it does
        not defend against another process rearranging the drive while
        creation runs.

        Args:
            path: A directory of the installation.

        Raises:
            USBCreationError: ``path`` exists and is not a real directory.
        """
        try:
            entry = os.lstat(path)
        except FileNotFoundError:
            return
        if cls._is_link_like(entry):
            raise USBCreationError(
                f"{path} on the drive is a symbolic link or junction; refusing to write "
                "the installation through it. Remove it and run create-usb again."
            )
        if not stat.S_ISDIR(entry.st_mode):
            raise USBCreationError(
                f"{path} on the drive is not a directory; remove it and run create-usb again."
            )

    @classmethod
    def _claim_drive_directory(cls, path: Path) -> None:
        """Create ``path`` as a directory, or accept an existing real one.

        Args:
            path: A directory of the installation whose parent already exists.

        Raises:
            USBCreationError: ``path`` is a symbolic link or not a directory
                (see :meth:`_refuse_linked_directory`).
        """
        cls._refuse_linked_directory(path)
        try:
            os.mkdir(path)  # never follows a link in the final component
        except FileExistsError:
            cls._refuse_linked_directory(path)

    @staticmethod
    def _open_drive_sibling(path: Path, mode: int) -> Tuple[int, Path]:
        """Create the temporary sibling a drive file is written to.

        ``mode`` is the creation mode: the process umask still applies, as it
        did when these files were written with a plain ``open()``, so a
        strict umask is never widened (gitlab#390).
        """
        tmp_path = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
        flags = (
            os.O_CREAT
            | os.O_EXCL
            | os.O_WRONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_BINARY", 0)
        )
        return os.open(tmp_path, flags, mode), tmp_path

    @staticmethod
    def _commit_drive_sibling(handle, tmp_path: Path, path: Path) -> bool:
        """Flush and rename the sibling over its destination.

        Returns:
            True when the file system confirmed both the content and the
            rename (gitlab#398); False when the file is in place but one of
            the two was not confirmed. A failed write-out raises.
        """
        confirmed = True
        handle.flush()
        try:
            os.fsync(handle.fileno())
        except OSError as sync_error:
            # gitlab#396: only "this file system cannot sync" is tolerated. A
            # real failure (I/O error, no space left, a refused write-back)
            # means the new content may not be on the medium: it must not be
            # renamed over the old.
            if sync_error.errno not in _FSYNC_UNSUPPORTED_ERRNOS:
                raise
            # gitlab#398: tolerated, never silently
            _durability_unconfirmed(sync_error)
            confirmed = False
        handle.close()
        os.replace(tmp_path, path)
        # Make the rename itself durable where a directory can be synced.
        try:
            dir_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        except OSError:
            # Windows has no directory handles to sync (and no O_DIRECTORY):
            # there the synced content is all that can be confirmed. (OPEN,
            # gitlab#398: a durable rename there would be MoveFileExW with
            # MOVEFILE_WRITE_THROUGH; not done - it cannot be tested here.)
            # Elsewhere a directory that cannot be opened leaves the rename
            # unconfirmed.
            return confirmed and not hasattr(os, "O_DIRECTORY")
        try:
            os.fsync(dir_fd)
        except OSError as sync_error:
            # The file is in place and its content was synced; what is not
            # confirmed is the rename. Failing now would report a write that
            # happened as one that did not (gitlab#398).
            confirmed = False
            if sync_error.errno in _FSYNC_UNSUPPORTED_ERRNOS:
                _durability_unconfirmed(sync_error)
            else:
                code = errno.errorcode.get(sync_error.errno, str(sync_error.errno))
                logger.warning(
                    "%s was written, but the drive reported an error when its directory "
                    "was synced (%s); check the drive.",
                    path.name,
                    code,
                )
        finally:
            os.close(dir_fd)
        return confirmed

    @classmethod
    def _write_drive_file(cls, path: Path, data: bytes, mode: int = 0o600) -> bool:
        """Write ``data`` to ``path`` on the drive without following a symbolic link.

        gitlab#389 / gitlab#390: a plain ``open(path, "wb")`` follows a link
        planted at that name on the removable drive and overwrites its target
        as the invoking user. The bytes go to a freshly created sibling
        (``O_CREAT|O_EXCL|O_NOFOLLOW``) that is then renamed over ``path`` - a
        rename replaces a link itself, never its target. Same scheme as the
        workspace vault.

        Only the final path component is protected here; the installation's
        directories are checked by :meth:`_claim_drive_directory`.

        Args:
            path: Destination on the drive.
            data: The complete file content.
            mode: Creation mode of the new file (owner-only by default),
                reduced by the process umask; ignored where the filesystem
                has no modes.

        Returns:
            True when the file system confirmed that content and rename are
            on the medium, False when the file is in place unconfirmed
            (:meth:`_commit_drive_sibling`).

        Raises:
            OSError: If the sibling cannot be created or moved into place.
        """
        fd, tmp_path = cls._open_drive_sibling(path, mode)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                return cls._commit_drive_sibling(handle, tmp_path, path)
        except BaseException:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise

    @classmethod
    def _copy_to_drive(cls, source, path: Path, mode: int = 0o600) -> bool:
        """Copy the file ``source`` to ``path`` on the drive, as :meth:`_write_drive_file`.

        Args:
            source: The file to copy (off the drive; followed like any path
                the user names).
            path: Destination on the drive.
            mode: Creation mode of the new file, reduced by the process umask.

        Raises:
            OSError: If the source cannot be read or the copy cannot be placed.
        """
        fd, tmp_path = cls._open_drive_sibling(path, mode)
        try:
            with os.fdopen(fd, "wb") as handle:
                with open(source, "rb") as reader:
                    shutil.copyfileobj(reader, handle)
                return cls._commit_drive_sibling(handle, tmp_path, path)
        except BaseException:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise

    def _create_hash_manifest(
        self,
        portable_root: Path,
        password: str,
        hash_config: Optional[Dict] = None,
        manifest_password: Optional[str] = None,
        manifest_security_profile: Optional[str] = None,
        manifest_hash_config: Optional[Dict] = None,
        algorithm: str = "fernet",
    ) -> Dict:
        """
        Create cryptographic hash manifest for manual verification.

        This creates an encrypted file containing SHA3-512 hashes of all Python scripts
        and other critical files. Users can decrypt this manifest manually to verify
        file integrity without relying on potentially tampered verification code.
        """
        try:
            import hashlib
            import json
            import time

            # Determine manifest password (3-tier approach)
            if manifest_password:
                # Tier 2 or 3: Use custom manifest password
                actual_manifest_password = manifest_password
                actual_manifest_hash_config = (
                    manifest_hash_config if manifest_hash_config else hash_config
                )
            else:
                # Tier 1: Use main password and hash config
                actual_manifest_password = password
                actual_manifest_hash_config = hash_config

            # Files to hash for manifest
            files_to_hash = []
            hash_patterns = list(self._HASH_MANIFEST_PATTERNS)

            # gitlab#396: enumerated without looking through a link (the
            # tree includes the user's workspace) and read through the bounded
            # no-follow reader; rglob + is_file + open followed links.
            import fnmatch

            regular_files = self._workspace_regular_files(portable_root)
            for pattern in hash_patterns:
                files_to_hash.extend(
                    path for path in regular_files if fnmatch.fnmatch(path.name, pattern)
                )

            # Calculate SHA3-512 hashes
            file_hashes = {}
            for file_path in files_to_hash:
                if not file_path.name.startswith("."):
                    try:
                        file_content = self._read_drive_file(
                            file_path, self._MAX_HASH_BYTES, "installation file"
                        )
                        if file_content is None:
                            continue

                        # Use SHA3-512 for maximum collision resistance
                        file_hash = hashlib.sha3_512(file_content).hexdigest()
                        relative_path = str(file_path.relative_to(portable_root))
                        file_hashes[relative_path] = {
                            "sha3_512": file_hash,
                            "size": len(file_content),
                            "type": file_path.suffix,
                        }

                    except USBCreationError:
                        # gitlab#397: a file that cannot be read (replaced by
                        # a link, oversized) must not just be missing from the
                        # manifest - it could then change without a trace.
                        raise
                    except Exception as e:
                        logger.warning(f"Failed to hash file {file_path}: {e}")

            # Create manifest data
            manifest_data = {
                "version": "1.0",
                "created_at": time.time(),
                "description": "Cryptographic hash manifest for manual verification",
                "hash_algorithm": "SHA3-512",
                "file_count": len(file_hashes),
                "files": file_hashes,
                "manifest_config": {
                    "password_type": "custom" if manifest_password else "main",
                    "security_profile": manifest_security_profile,
                    "hash_config_type": (
                        "custom" if manifest_hash_config else "main" if hash_config else "pbkdf2"
                    ),
                },
            }

            # Serialize to JSON
            manifest_json = json.dumps(manifest_data, indent=2)

            # gitlab#337 / gitlab#387: a configuration encrypt_file refuses
            # for recording KDF parameters it never applies is refused here
            # with its reason, before any temp file exists. The outer handler
            # turns it into `created: False`, which create_portable_usb
            # reports as a failed drive (gitlab#389); there is no weaker
            # fallback manifest any more.
            from ..crypt_core import LATEST_STABLE_FORMAT_VERSION, _reject_unapplied_kdf_parameters

            _reject_unapplied_kdf_parameters(
                actual_manifest_hash_config, LATEST_STABLE_FORMAT_VERSION, None
            )

            # Use the same encryption format as main CLI
            try:
                import os
                import tempfile

                from ..crypt_core import EncryptionAlgorithm, encrypt_file

                # Both temp paths are CLAIMED by mkstemp, not derived by
                # string concatenation (gitlab#204). The output used to be
                # `temp_input_path + ".enc"` -- an unclaimed sibling in the
                # shared temp directory whose name anyone able to list it
                # could derive, and encrypt_file's default secure_mode=False
                # meant a symlink planted there was followed, giving a local
                # attacker an arbitrary file overwrite as this user.
                input_fd, temp_input_path = tempfile.mkstemp(suffix=".manifest")
                with os.fdopen(input_fd, "w", encoding="utf-8") as temp_input:
                    temp_input.write(manifest_json)

                output_fd, temp_output_path = tempfile.mkstemp(suffix=".manifest.enc")
                os.close(output_fd)

                try:
                    # Convert string algorithm to EncryptionAlgorithm enum
                    if isinstance(algorithm, str):
                        algo_enum = EncryptionAlgorithm(algorithm)
                    else:
                        algo_enum = algorithm

                    # Use the main CLI encryption function
                    success = encrypt_file(
                        input_file=temp_input_path,
                        output_file=temp_output_path,
                        password=password_to_bytes(actual_manifest_password),  # gitlab#360
                        hash_config=actual_manifest_hash_config,
                        algorithm=algo_enum,
                        quiet=True,
                        progress=False,
                        verbose=False,
                        debug=False,
                        # O_NOFOLLOW on the output: refuse a symlink at that
                        # path rather than writing through it (gitlab#204).
                        secure_mode=True,
                    )

                    if success:
                        # Copy the encrypted result to final location
                        manifest_file = portable_root / "hash_manifest.enc"
                        with open(temp_output_path, "rb") as temp_f:
                            encrypted_content = temp_f.read()

                        # never through a link planted on the drive (gitlab#389)
                        self._write_drive_file(manifest_file, encrypted_content)
                    else:
                        raise Exception("Main CLI encryption failed")

                finally:
                    # Clean up temporary files
                    try:
                        os.unlink(temp_input_path)
                        if os.path.exists(temp_output_path):
                            os.unlink(temp_output_path)
                    except Exception as e:
                        logger.warning(f"Failed to cleanup temp files: {e}")

            except ImportError as e:
                # gitlab#387: there used to be a second format here for ANY
                # failure of encrypt_file - AES-GCM under a key derived by
                # _derive_encryption_key from the hash stages alone (no Argon2,
                # no scrypt), written as a bare nonce||ciphertext that the
                # documented `decrypt hash_manifest.enc` cannot even read. A
                # refused configuration or a transient error silently became a
                # weaker manifest. A drive without a manifest is reported; a
                # manifest under a weaker key than requested is never written.
                raise RuntimeError(f"manifest encryption is unavailable: {e}") from e

            # Create verification instructions
            instructions_content = f"""# 🔐 Hash Manifest Verification Instructions

This USB drive contains an encrypted hash manifest for manual security verification.

## 📋 What is this?
The hash manifest contains SHA3-512 hashes of all critical files (Python scripts, executables, etc.).
You can decrypt and verify this manifest manually to ensure files haven't been tampered with.

## 🛡️ Security Model:
- **If you can decrypt this file with your password** → hashes are authentic
- **If file won't decrypt** → manifest has been tampered with
- **If hashes don't match** → files have been tampered with

## 🔍 Manual Verification Steps:

### Step 1: Decrypt the manifest
```bash
# Option A: Using system OpenSSL (if available)
# Note: This is a complex process requiring manual key derivation

# Option B: Using main OpenSSL Encrypt CLI (if available)
python3 /path/to/openssl_encrypt/crypt.py decrypt hash_manifest.enc

# Option C: Using portable Python script (advanced users)
# See verification script below
```

### Step 2: Compare file hashes
```bash
# Calculate fresh SHA3-512 hashes
sha3sum -a 512 *.py *.sh *.bat

# Compare with decrypted manifest hashes
# All hashes should match exactly
```

## ⚙️ Configuration:
- **Manifest Password**: {"Custom password" if manifest_password else "Same as main password"}
- **Security Profile**: {manifest_security_profile or "Same as main profile"}
- **Hash Config**: {"Custom configuration" if manifest_hash_config else "Same as main config" if hash_config else "PBKDF2 fallback"}

## 📝 File Coverage:
This manifest covers {len(file_hashes)} files including Python scripts, executables, and configuration files.

## 🚨 Security Warning:
Only trust this manifest if:
1. You can decrypt it with your password
2. The USB has been in your physical control
3. File hashes match fresh calculations

If any verification step fails, assume the USB has been compromised!
"""

            instructions_file = portable_root / "VERIFY_INTEGRITY.md"
            self._write_drive_file(
                instructions_file, instructions_content.encode("utf-8"), mode=0o644
            )

            # Clean up sensitive data (handled by main CLI encryption function)

            return {
                "created": True,
                "manifest_file": str(manifest_file.relative_to(portable_root)),
                "instructions_file": str(instructions_file.relative_to(portable_root)),
                "files_covered": len(file_hashes),
                "password_type": "custom" if manifest_password else "main",
                "security_profile": manifest_security_profile,
                "hash_algorithm": "SHA3-512",
            }

        except Exception as e:
            logger.error(f"Failed to create hash manifest: {e}")
            # gitlab#387: a re-created drive must not keep the manifest (and its
            # instructions) of an earlier run next to "manifest not created".
            for stale in ("hash_manifest.enc", "VERIFY_INTEGRITY.md"):
                try:
                    (portable_root / stale).unlink()
                except FileNotFoundError:
                    pass
                except OSError as cleanup_error:
                    logger.warning(f"Could not remove stale {stale}: {cleanup_error}")
            return {"created": False, "error": str(e)}

    # Never copied onto a drive that is carried around (gitlab#203). The
    # copy previously had no filter at all, so a source checkout put the
    # unittests tree -- including four test identity private keys -- onto
    # removable media unencrypted, typically FAT32 where the mode bits
    # copy2 preserves mean nothing.
    _PROJECT_COPY_EXCLUDE_NAMES = frozenset({"unittests", "__pycache__", ".git", ".pytest_cache"})
    _PROJECT_COPY_EXCLUDE_SUFFIXES = (
        ".pem",
        ".key",
        ".pqc",
        "_private.bin",  # raw test keys next to the FORMAT.md vectors (gitlab#306)
        ".pyc",
        ".pyo",
    )

    @staticmethod
    def _restrict_to_owner(path) -> None:
        """Make a drive artifact owner-only where the filesystem allows it.

        Nothing on this path was chmod'd except the three files deliberately
        made 0755, so the salt, the integrity manifest, the portable config
        and the encrypted keystore were created at the process umask --
        typically 0644 (gitlab#207). That is meaningless on FAT32, which is
        the common case, and exposed the moment the target is a real
        filesystem, which create-usb permits.

        Best effort by design: a chmod on a filesystem without POSIX modes
        raises, and failing the whole drive creation over it would be worse
        than the exposure it prevents.
        """
        try:
            os.chmod(path, 0o600)
        except OSError as error:
            logger.debug(f"Could not restrict permissions on {path}: {error}")

    @classmethod
    def _project_copy_ignore(cls, directory, names):
        """shutil.copytree ignore callback: key material and build junk.

        Deliberately name-based rather than path-based so it applies at
        every depth -- a key does not become safe to ship by sitting one
        directory further down.
        """
        ignored = set()
        for name in names:
            if name in cls._PROJECT_COPY_EXCLUDE_NAMES:
                ignored.add(name)
            elif name.endswith(cls._PROJECT_COPY_EXCLUDE_SUFFIXES):
                ignored.add(name)
        return ignored

    def _copy_openssl_encrypt_project(self, portable_root: Path) -> None:
        """Copy the openssl_encrypt project to USB for full CLI compatibility.

        Key material, the test tree and build caches are excluded
        (gitlab#203), and symlinks are copied as links rather than
        dereferenced -- dereferencing pulls a target's contents in from
        outside the copied subtree.
        """
        try:
            import inspect
            import shutil

            # Find the openssl_encrypt project root by going up from this file
            current_file = Path(inspect.getfile(inspect.currentframe()))

            # Navigate up to find the project root (where setup.py or pyproject.toml should be)
            project_root = current_file.parent
            while project_root != project_root.parent:
                # Look for project markers
                if any(
                    (project_root / marker).exists()
                    for marker in ["setup.py", "pyproject.toml", "openssl_encrypt"]
                ):
                    if (project_root / "openssl_encrypt").exists():
                        break
                project_root = project_root.parent

            if not (project_root / "openssl_encrypt").exists():
                logger.warning(
                    "Could not find openssl_encrypt project root, using fallback location"
                )
                # Try alternative approach - look for the module directory
                import openssl_encrypt

                project_root = Path(openssl_encrypt.__file__).parent.parent

            # Target directory on USB
            usb_project_dir = portable_root / self.LIBRARY_DIR
            # gitlab#390: never copy the library through a link planted there
            self._refuse_linked_directory(usb_project_dir)

            # Copy the openssl_encrypt module
            openssl_encrypt_src = project_root / "openssl_encrypt"
            if openssl_encrypt_src.exists():
                if usb_project_dir.exists():
                    shutil.rmtree(usb_project_dir)

                # Filtered copy: no key material, no test tree, no caches,
                # and symlinks stay symlinks (gitlab#203).
                shutil.copytree(
                    openssl_encrypt_src,
                    usb_project_dir / "openssl_encrypt",
                    ignore=self._project_copy_ignore,
                    symlinks=True,
                )

                # Copy essential project files
                essential_files = [
                    "README.md",
                    "LICENSE",
                    "requirements.txt",
                    "setup.py",
                    "pyproject.toml",
                ]
                for file_name in essential_files:
                    src_file = project_root / file_name
                    if src_file.exists():
                        self._copy_to_drive(src_file, usb_project_dir / file_name, mode=0o644)

                # Create __init__.py to make it a package
                self._write_drive_file(usb_project_dir / "__init__.py", b"", mode=0o644)

                logger.debug(f"Successfully copied openssl_encrypt project to {usb_project_dir}")

                return {
                    "copied": True,
                    "source": str(openssl_encrypt_src),
                    "target": str(usb_project_dir),
                    "size": self._get_directory_size(usb_project_dir),
                }
            else:
                logger.warning(f"OpenSSL Encrypt source directory not found: {openssl_encrypt_src}")
                return {"copied": False, "error": "Source directory not found"}

        except USBCreationError:
            raise  # a refused (linked) library directory is not a soft failure
        except Exception as e:
            logger.error(f"Failed to copy openssl_encrypt project: {e}")
            return {"copied": False, "error": str(e)}

    def _get_directory_size(self, directory: Path) -> int:
        """Calculate total size of a directory in bytes"""
        total_size = 0
        try:
            for file_path in directory.rglob("*"):
                if file_path.is_file():
                    total_size += file_path.stat().st_size
        except Exception:
            pass
        return total_size


# Convenience functions
def create_portable_usb(
    usb_path: str, password: str, hash_config: Optional[Dict] = None, **kwargs
) -> Dict[str, any]:
    """
    Create encrypted portable USB drive

    Args:
        usb_path: Path to USB drive
        password: Master password for encryption
        hash_config: Hash chaining configuration (same format as main CLI)
        **kwargs: Additional options for USBDriveCreator

    Returns:
        Creation results dictionary
    """
    security_profile = USBSecurityProfile(kwargs.pop("security_profile", "standard"))
    creator = USBDriveCreator(security_profile)
    return creator.create_portable_usb(usb_path, password, hash_config=hash_config, **kwargs)


_WORKSPACE_MARKER_MAX_BYTES = 64 * 1024
# Bound once to the class it belongs to: module-level callers keep working
# when the class name is replaced (tests patch it).
_read_drive_file = USBDriveCreator._read_drive_file


def resolve_recorded_security_profile(
    portable_root: Union[str, Path],
) -> Optional[USBSecurityProfile]:
    """Read the security profile a drive was created with (gitlab#362).

    The workspace marker ``data/.workspace`` records ``security_profile`` at
    creation. It is plaintext and unauthenticated, so it is only a hint for
    which PBKDF2 fallback work factor to derive with: a wrong value makes the
    verification fail, which is what happens today for every non-STANDARD
    drive. Anything unexpected is ignored.

    Args:
        portable_root: The ``openssl_encrypt_portable`` directory on the drive.

    Returns:
        The recorded profile, or None when there is no usable record.
    """
    marker = Path(portable_root) / "data" / ".workspace"
    try:
        # The one reader for files of the drive (gitlab#395 / gitlab#396):
        # no link followed, no blocking on a FIFO, bounded, and the opened
        # file is the one that was examined.
        try:
            blob = _read_drive_file(marker, _WORKSPACE_MARKER_MAX_BYTES, "workspace marker")
        except USBCreationError:
            return None
        if blob is None:
            return None
        recorded = json.loads(blob.decode("utf-8"))
        if not isinstance(recorded, dict):
            return None
        value = recorded.get("security_profile")
        if not isinstance(value, str):
            return None
        return USBSecurityProfile(value)
    except (OSError, ValueError, RecursionError):
        return None


def verify_usb_integrity(
    usb_path: str,
    password: str,
    hash_config: Optional[Dict] = None,
    security_profile: Optional[Union[str, USBSecurityProfile]] = None,
) -> Dict[str, any]:
    """
    Verify USB drive integrity

    Args:
        usb_path: Path to USB drive
        password: Master password for verification
        hash_config: Hash chaining configuration (same format as main CLI)
        security_profile: Profile to derive the PBKDF2 fallback with. None
            uses the profile recorded on the drive, or STANDARD when there
            is none (gitlab#362).

    Returns:
        Verification results dictionary

    Raises:
        ValueError: If ``security_profile`` is not a known profile name.
    """
    if security_profile is None:
        profile = (
            resolve_recorded_security_profile(Path(usb_path) / _PORTABLE_DIR_NAME)
            or USBSecurityProfile.STANDARD
        )
    elif isinstance(security_profile, USBSecurityProfile):
        profile = security_profile
    else:
        profile = USBSecurityProfile(security_profile)  # ValueError on an unknown name
    creator = USBDriveCreator(profile)
    return creator.verify_usb_integrity(usb_path, password, hash_config)
