#!/usr/bin/env python3
"""
Identity Management Module

This module provides identity management for asymmetric cryptography.
Each identity has:
- Encryption keypair (ML-KEM for key encapsulation)
- Signing keypair (ML-DSA for digital signatures)

Private keys are encrypted at rest using Argon2id + AES-256-GCM.

Directory structure:
    ~/.openssl_encrypt/identities/
    ├── alice/
    │   ├── identity.json
    │   ├── encryption_public.pem
    │   ├── encryption_private.pem
    │   ├── signing_public.pem
    │   └── signing_private.pem
    └── contacts/
        └── bob_public.json
"""

import base64
import json
import logging
import os
import secrets
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .crypto_secure_memory import CryptoKey

# Import protection classes
from .identity_protection import (
    HSMNotAvailableError,
    IdentityKeyProtectionService,
    IdentityProtection,
    InvalidCredentialsError,
    ProtectionLevel,
)
from .json_validator import SecureJSONValidator, get_json_validator
from .pqc import PQCipher
from .pqc_signing import PQCSigner, calculate_fingerprint, calculate_fingerprint_v2
from .secure_memory import secure_memzero

# Set up module-level logger
logger = logging.getLogger(__name__)

# Try to import argon2
try:
    import argon2

    ARGON2_AVAILABLE = True
except ImportError:
    ARGON2_AVAILABLE = False


class IdentityError(Exception):
    """Base exception for identity operations"""

    pass


class IdentityNotFoundError(IdentityError):
    """Raised when identity not found"""

    pass


class IdentityExistsError(IdentityError):
    """Raised when identity already exists"""

    pass


class IdentityKeyChangedError(IdentityError):
    """Raised when importing/adding an identity whose name already exists but
    whose keys (fingerprint) differ from the stored ones (M8).

    This is the TOFU key-substitution case: the previously pinned contact's
    keys would be replaced by different keys. It must be accepted deliberately
    (explicit override / interactive confirmation), never silently on a plain
    --overwrite.
    """

    def __init__(self, name: str, old_fingerprint: str, new_fingerprint: str):
        self.name = name
        self.old_fingerprint = old_fingerprint
        self.new_fingerprint = new_fingerprint
        super().__init__(
            f"Key change detected for identity '{name}': the stored key "
            f"fingerprint ({old_fingerprint}) differs from the imported one "
            f"({new_fingerprint}). Refusing to replace a pinned identity's keys "
            f"without explicit confirmation."
        )


class IdentityNamespaceCollisionError(IdentityExistsError):
    """Raised when a name is already taken by the OTHER kind of entry.

    Distinct from IdentityExistsError so a caller can tell "your store
    refused a name collision" from "no such key" -- the keyserver path
    otherwise reports both as a lookup failure (gitlab#173).
    """


class IdentityAmbiguousError(IdentityError):
    """Raised when a fingerprint lookup matches more than one identity."""

    pass


import re

from .crypt_utils import eprint, sanitize_for_display

# Strict pattern for identity names: alphanumeric, hyphens, underscores, dots.
# No path separators, no ".." sequences, no leading dots.
_IDENTITY_NAME_RE = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9._-]*\Z")

# Directory name the store uses for pinned contacts; never a valid entry name.
_CONTACTS_DIR_NAME = "contacts"


#: gitlab#419: until 1.4.10 the name and algorithm patterns ended in "$",
#: which also matches before ONE trailing line break, so release 1.4.9 could
#: store (and load) an identity called "alice\n". Nothing new of that kind
#: can be created, imported or added. An identity that is already stored is
#: still loaded and found on the 1.4 line, with a warning that names it; the
#: 1.5 line refuses it.
STORED_TRAILING_LINE_BREAK_ACCEPTED = True

_warned_trailing_line_break = set()


def _stored_value_of_1_4_9(value, pattern, what: str) -> bool:
    """Whether ``value`` is what 1.4.9 accepted beyond the pattern (gitlab#419).

    Args:
        value: The stored value.
        pattern: The compiled pattern the value has to match.
        what: What the value is, for the warning.

    Returns:
        bool: True when the value is a valid one followed by exactly one
        line break and this line still accepts that for stored identities.
    """
    if (
        not STORED_TRAILING_LINE_BREAK_ACCEPTED
        or not isinstance(value, str)
        or not value.endswith("\n")
        or not pattern.match(value[:-1])
    ):
        return False
    if (what, value) not in _warned_trailing_line_break:
        _warned_trailing_line_break.add((what, value))
        eprint(
            f"WARNING: stored identity {what} '{sanitize_for_display(value)}' ends with a "
            "line break. Releases up to 1.4.9 accepted that; it is still read, but it "
            "can be mistaken for the name without the line break. Remove or re-create "
            "this identity (release 1.5 refuses it)."
        )
    return True


def validate_identity_name(name: str, stored: bool = False) -> None:
    """Validate that an identity name is safe for use as a directory name.

    Rejects path traversal attempts (e.g., "../../etc"), absolute paths,
    names with path separators, and names starting with dots.

    Args:
        name: Identity name to validate.
        stored: The name is read from, or looks up, an identity that is
            already stored (see ``STORED_TRAILING_LINE_BREAK_ACCEPTED``);
            never set for a name that is being created, imported or added.

    Raises:
        IdentityError: If the name is invalid or potentially malicious.
    """
    if not name:
        raise IdentityError("Identity name cannot be empty")
    if len(name) > 255:
        raise IdentityError("Identity name too long (max 255 characters)")
    # A stored name that only differs from a valid one by the one trailing
    # line break release 1.4.9 let through skips the pattern - and nothing
    # else: the checks below are applied to it exactly as 1.4.9 applied them.
    if not (stored and _stored_value_of_1_4_9(name, _IDENTITY_NAME_RE, "name")) and not (
        _IDENTITY_NAME_RE.match(name)
    ):
        # The rejected value is echoed in error output; a name carrying ANSI
        # escapes must not reach the terminal verbatim (gitlab#172).
        raise IdentityError(
            f"Invalid identity name '{sanitize_for_display(name)}': must contain only "
            f"alphanumeric characters, hyphens, underscores, and dots, "
            f"and must not start with a dot"
        )
    if ".." in name:
        raise IdentityError(
            f"Invalid identity name '{sanitize_for_display(name)}': must not contain '..'"
        )
    # `contacts` is the container directory inside the identity store, so an
    # entry of that name would be written INTO it: unlistable (list_identities
    # skips the container), unreportable, yet resolvable by get_by_name -- and
    # deleting it would remove every pinned contact in the store (gitlab#173).
    # Case-folded because the store lives on case-insensitive filesystems too.
    if name.casefold() == _CONTACTS_DIR_NAME:
        raise IdentityError(
            f"Invalid identity name '{sanitize_for_display(name)}': "
            f"'{_CONTACTS_DIR_NAME}' is reserved for the identity store itself"
        )


# RFC 5321 caps a mailbox at 254 octets; 320 leaves headroom for the
# historical 64+1+255 reading without admitting unbounded strings.
_IDENTITY_EMAIL_MAX = 320

# Deliberately its own policy, NOT reuse of the display sanitizer's class:
# that helper may grow (it now escapes backslash and bidi controls for
# display unambiguity), and an input-validation rule that silently shifts
# with a presentation helper would start rejecting bundles that were
# previously accepted, under an error message that no longer describes the
# cause. C0, DEL, C1 — the terminal-control class — plus the Unicode
# bidi/format controls: those pass every terminal-escape check yet reorder
# text in any renderer implementing UAX #9 (Flutter does), and U+2028/U+2029
# are mandatory line breaks under UAX #14, so a GUI consumer of the
# machine-readable channel would render attacker text on its own line
# (gitlab#183). Zero-width space/joiners are deliberately NOT rejected:
# U+200C/U+200D are load-bearing in Persian and Indic scripts and in emoji
# sequences, and the display side neutralizes them.
_IDENTITY_CONTROL_CHAR_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2028\u2029\u2066-\u2069]"
)


def _validate_display_text(value, field: str, max_len: int) -> None:
    """Reject a non-string, overlong, or control-character-bearing field.

    Shared rule for untrusted display-only metadata (email, created_at):
    what is dangerous to display or store is rejected; the offending value
    is never interpolated into the message.

    Args:
        value: Field value from an untrusted document.
        field: Field name for the error message.
        max_len: Maximum accepted length in characters.

    Raises:
        IdentityError: If the value is not a string, too long, or contains
            control characters.
    """
    if not isinstance(value, str):
        raise IdentityError(f"Identity {field} must be a string")
    if len(value) > max_len:
        raise IdentityError(f"Identity {field} too long (max {max_len} characters)")
    if _IDENTITY_CONTROL_CHAR_RE.search(value):
        raise IdentityError(f"Identity {field} must not contain control characters")


def validate_identity_email(email) -> None:
    """Validate an identity email taken from an untrusted import document.

    Unlike ``name`` (which becomes a directory name and is locked to a strict
    regex), ``email`` is display-only metadata — so this rejects only what is
    dangerous to display or store: non-strings, unbounded lengths, and
    control characters that could smuggle terminal escape sequences into
    output printed next to the fingerprint (gitlab#172).

    Args:
        email: Value of the document's ``email`` field; ``None`` is valid.

    Raises:
        IdentityError: If the email is not a string, too long, or contains
            control characters. The offending value is never interpolated
            into the message.
    """
    if email is None:
        return
    _validate_display_text(email, "email", _IDENTITY_EMAIL_MAX)


def validate_identity_created_at(created_at) -> None:
    """Validate an identity's created_at timestamp from an untrusted source.

    An ISO 8601 timestamp needs ~35 characters; 64 is generous. The field is
    displayed by the keyserver trust prompt directly BELOW the fingerprint
    line, so an unconstrained value is a cursor-movement vector against the
    fingerprint the user is being told to verify (gitlab#172).

    Args:
        created_at: Value of the document's ``created_at`` field.

    Raises:
        IdentityError: If the value is not a string, too long, or contains
            control characters.
    """
    _validate_display_text(created_at, "created_at", 64)


# Algorithm identifiers ("ML-KEM-768", "ML-DSA-65", legacy "Dilithium3").
# Displayed directly under the Fingerprint: line, so they get the same
# format contract as the sidecar's algorithm field (gitlab#172). "+", "_"
# and "." are deliberately excluded — no identity algorithm ever used them;
# if 1.5.x exposes SLH-DSA under the legacy "SPHINCS+..." spelling, widen
# this to the new canonical name, not to "+".
_IDENTITY_ALGORITHM_RE = re.compile(r"\A[A-Za-z0-9-]{1,32}\Z")


# gitlab#339: bounds for key material taken from an untrusted document or key
# store. The largest value in use is an SLH-DSA signature of about 50 KiB
# (about 67 KiB encoded); public keys and wrapped private keys are far smaller.
MAX_ENCODED_KEY_FIELD_CHARS = 256 * 1024
MAX_KEY_FILE_BYTES = 1024 * 1024


def decode_key_field(value, field: str) -> bytes:
    """Decode a base64 key or signature field of an untrusted document.

    Not strict on the 1.4 line: characters outside the alphabet are skipped,
    as every earlier 1.4 release did, so no stored or exchanged document that
    was accepted before is refused.

    Args:
        value: The field value as parsed from JSON.
        field: The field name, for the error message.

    Returns:
        The decoded bytes.

    Raises:
        IdentityError: If the value is not a string, is longer than
            MAX_ENCODED_KEY_FIELD_CHARS or is not valid base64.
    """
    if not isinstance(value, str):
        raise IdentityError(f"{field} must be a base64 string")
    if len(value) > MAX_ENCODED_KEY_FIELD_CHARS:
        raise IdentityError(
            f"{field} exceeds the maximum of {MAX_ENCODED_KEY_FIELD_CHARS} characters"
        )
    try:
        return base64.b64decode(value, validate=False)
    except ValueError:  # binascii.Error is a ValueError
        raise IdentityError(f"{field} is not valid base64") from None


def read_key_file(path) -> bytes:
    """Read one key file of an identity directory with a size bound.

    Args:
        path: Path of the key file.

    Returns:
        The file contents.

    Raises:
        IdentityError: If the file is larger than MAX_KEY_FILE_BYTES.
    """
    with open(path, "rb") as f:
        data = f.read(MAX_KEY_FILE_BYTES + 1)
    if len(data) > MAX_KEY_FILE_BYTES:
        raise IdentityError(
            f"key file '{sanitize_for_display(os.path.basename(str(path)))}' exceeds "
            f"the maximum of {MAX_KEY_FILE_BYTES} bytes"
        )
    return data


def validate_identity_algorithm(algorithm, stored: bool = False) -> None:
    """Validate an algorithm identifier from an untrusted source.

    Args:
        algorithm: Value of an ``encryption_algorithm`` /
            ``signing_algorithm`` field.
        stored: The value is read from an identity that is already stored
            (see ``STORED_TRAILING_LINE_BREAK_ACCEPTED``).

    Raises:
        IdentityError: If the value is not a plausible algorithm name. The
            offending value is never interpolated into the message.
    """
    if stored and _stored_value_of_1_4_9(algorithm, _IDENTITY_ALGORITHM_RE, "algorithm"):
        return
    if not isinstance(algorithm, str) or not _IDENTITY_ALGORITHM_RE.match(algorithm):
        raise IdentityError("Identity algorithm is not a valid algorithm name")


# Both fingerprint generations (v1 legacy and v2) format as lowercase hex
# byte pairs joined by colons (pqc_signing.calculate_fingerprint). 191 chars
# is a SHA-512 fingerprint (64 pairs); nothing legitimate is longer.
_IDENTITY_FINGERPRINT_MAX = 191
_IDENTITY_FINGERPRINT_RE = re.compile(r"\A[0-9a-f]{2}(:[0-9a-f]{2})+\Z")


def validate_identity_fingerprint(fingerprint) -> None:
    """Validate the format of a fingerprint from an untrusted source.

    Every fingerprint this tool has ever written is lowercase hex pairs
    joined by colons; anything else in a stored identity file or an imported
    document is crafted or corrupted. Format validation keeps an arbitrary
    attacker string out of the ``Fingerprint:`` display sites — the exact
    line out-of-band verification depends on (gitlab#172). Consistency with
    the actual keys is checked separately (check_fingerprint_consistency).

    Args:
        fingerprint: Fingerprint string from a document or stored file.

    Raises:
        IdentityError: If the value is not a colon-separated lowercase hex
            fingerprint. The offending value is never interpolated into the
            message.
    """
    # Length first: a SHA-512 fingerprint is 64 pairs = 191 chars; the cap
    # keeps a multi-megabyte all-hex string from passing the regex and then
    # being printed in full.
    if (
        not isinstance(fingerprint, str)
        or len(fingerprint) > _IDENTITY_FINGERPRINT_MAX
        or not _IDENTITY_FINGERPRINT_RE.match(fingerprint)
    ):
        raise IdentityError("Identity fingerprint is not a colon-separated hex fingerprint")


def _sync_directory(directory) -> None:
    """Flush a directory's entries to the medium where the platform can."""
    try:
        descriptor = os.open(str(directory), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(descriptor)
    except OSError:
        pass
    finally:
        os.close(descriptor)


#: The files of a stored identity; ``_replace_identity_files`` writes siblings
#: ``.<file>.<16 hex>.tmp`` and backups ``.<file>.<16 hex>.bak`` beside them.
_IDENTITY_FILE_NAMES = (
    "encryption_private.pem",
    "signing_private.pem",
    "encryption_public.pem",
    "signing_public.pem",
    "identity.json",
)
_IDENTITY_LEFTOVER_RE = re.compile(
    r"\A\.(?P<target>"
    + "|".join(re.escape(name) for name in _IDENTITY_FILE_NAMES)
    + r")\.[0-9a-f]{16}\.(?:bak|tmp)\Z"
)
_warned_leftover_directories = set()


def _leftover_identity_entries(directory, targets=None) -> List[Path]:
    """Backups and siblings an interrupted save left in an identity directory (gitlab#419).

    A backup holds the PREVIOUS private key, sealed under the previous
    passphrase: left behind, it keeps an old passphrase useful.

    Args:
        directory: The identity directory.
        targets: Limit the result to leftovers of these file names.

    Returns:
        List[Path]: Regular files (never links or directories) whose name is
        exactly ``.<identity file>.<16 hex digits>.bak`` or ``.tmp``.
    """
    found = []
    try:
        names = sorted(os.listdir(str(directory)))
    except OSError:
        return found
    for name in names:
        match = _IDENTITY_LEFTOVER_RE.match(name)
        if not match or (targets is not None and match.group("target") not in targets):
            continue
        entry = Path(directory) / name
        try:
            if stat.S_ISREG(os.lstat(str(entry)).st_mode):
                found.append(entry)
        except OSError:
            continue
    return found


def _shown_names(paths) -> str:
    return ", ".join(sanitize_for_display(Path(path).name) for path in paths)


def _refuse_save_over_unresolved_backups(directory) -> None:
    """Refuse a save that would delete the only copy of previous private keys (gitlab#419).

    A ``.bak`` leftover is harmless when the save it belongs to went through:
    every sibling was renamed, so no ``.tmp`` leftover exists, and the
    identity in the directory is whole. Then the backups are stale copies of
    the previous keys and the caller sweeps them.

    After a rollback that failed - or a save that was killed between its
    renames - the directory can hold new files beside old ones, and the
    backups are the previous files that have to be put back. Sweeping them
    would destroy those. That state is recognised by ``.tmp`` leftovers
    beside the backups, by a missing identity file, or by an identity that
    does not load with a fingerprint consistent with its keys.

    Args:
        directory: The identity directory about to be saved into.

    Raises:
        IdentityError: When backups exist and the identity is not known to be whole.
    """
    leftovers = _leftover_identity_entries(directory)
    backups = [entry for entry in leftovers if entry.name.endswith(".bak")]
    if not backups:
        return
    whole = not any(entry.name.endswith(".tmp") for entry in leftovers)
    if whole:
        present = {name for name in _IDENTITY_FILE_NAMES if (Path(directory) / name).is_file()}
        whole = {"identity.json", "encryption_public.pem", "signing_public.pem"} <= present
        # a backup of a file that is gone: the save it belongs to did not finish
        whole = whole and all(
            _IDENTITY_LEFTOVER_RE.match(entry.name).group("target") in present for entry in backups
        )
    if whole:
        try:
            # recomputes the fingerprint from the stored public keys
            Identity.load(Path(directory), None, load_private_keys=False)
        except Exception:
            whole = False
    if whole:
        return
    shown = sanitize_for_display(str(directory))
    raise IdentityError(
        f"The identity in {shown} was left unfinished by an earlier save, and backups of "
        f"its previous files are still there: {_shown_names(backups)}. Saving now would "
        "delete them. To go back to the previous identity, rename each '.<file>.<hex>.bak' "
        "to '<file>' in that directory and remove the '.<file>.<hex>.tmp' entries; if the "
        "identity as it is now loads with your passphrase, remove the '.bak' and '.tmp' "
        "entries instead. Then run the command again."
    )


def _replace_identity_files(files, create_secure_file) -> None:
    """Replace the files of an identity so that a failure loses nothing (gitlab#419).

    0. Backups and siblings an earlier, interrupted save left for the same
       files are removed (regular files of exactly that name pattern only),
       and that is said.
    1. Every file is written completely to a sibling that is created
       exclusively and without following a link, and synced.
    2. Every target that exists gets a backup sibling (a hard link; a copy
       where links are not available).
    3. The siblings are renamed over their targets in the order given.

    A failure in step 1 or 2 removes what was created and leaves every target
    untouched. A failure in step 3 puts the backups back, so the identity is
    the old one again - all files of it, including identity.json, whose
    protection block the old private keys belong to - and only then removes
    the new siblings. If putting the backups back fails as well, nothing more
    is removed: backups and siblings stay beside the targets and the error
    names them. A rename replaces a link at the target instead of writing
    through it. A backup that cannot be removed after a successful save is
    named in a warning: it still holds the previous private key.

    Args:
        files: ``(target, data, level)`` triples in the order to rename.
        create_secure_file: The secure creator of ``file_permissions``.

    Raises:
        OSError: If a file cannot be written or renamed.
    """
    if not files:
        return
    directory = files[0][0].parent
    stale = _leftover_identity_entries(directory, {target.name for target, _d, _l in files})
    _refuse_save_over_unresolved_backups(directory)
    swept = []
    for entry in stale:
        try:
            os.unlink(str(entry))  # unlink never follows a link
            swept.append(entry)
        except OSError:
            pass
    if swept:
        eprint(
            f"Note: removed {len(swept)} file(s) an interrupted identity save had left in "
            f"{sanitize_for_display(str(directory))}: {_shown_names(swept)}"
        )
    staged = []  # (sibling, target, level) not yet renamed
    backups = []  # (backup, target) of targets that existed
    renamed = []  # targets already replaced
    try:
        for target, data, level in files:
            sibling = target.with_name(f".{target.name}.{secrets.token_hex(8)}.tmp")
            fd = create_secure_file(sibling, level, exclusive=True)
            staged.append((sibling, target, level))
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                try:
                    os.fsync(handle.fileno())
                except OSError:
                    pass  # a file system without fsync: the rename still is atomic
        for _sibling, target, level in staged:
            if not os.path.lexists(target):
                continue
            backup = target.with_name(f".{target.name}.{secrets.token_hex(8)}.bak")
            try:
                os.link(target, backup, follow_symlinks=False)
            except (OSError, NotImplementedError, TypeError):
                _copy_identity_file(target, backup, level, create_secure_file)
            backups.append((backup, target))
    except BaseException:
        # nothing was renamed: the targets are untouched
        for path in [sibling for sibling, _t, _l in staged] + [b for b, _t in backups]:
            try:
                os.unlink(path)
            except OSError:
                pass
        raise

    try:
        private = sum(1 for _s, target, _l in staged if target.name.endswith("_private.pem"))
        for position, (sibling, target, _level) in enumerate(list(staged), start=1):
            os.replace(sibling, target)
            renamed.append(target)
            staged.pop(0)
            if position == private:
                _sync_directory(directory)
    except BaseException as failure:
        try:
            had_backup = {target for _backup, target in backups}
            for backup, target in backups:
                if target in renamed:
                    os.replace(backup, target)
                else:
                    os.unlink(backup)  # its target was never replaced
            for target in renamed:
                if target not in had_backup:
                    os.unlink(target)  # a file the old identity did not have
        except OSError as rollback_failure:
            left = [b for b, _t in backups if os.path.lexists(b)]
            new = [sibling for sibling, _t, _l in staged if os.path.lexists(sibling)]
            raise OSError(
                f"Saving the identity failed ({failure}) and the previous files could "
                f"not be put back ({rollback_failure}). Nothing more was removed in "
                f"{sanitize_for_display(str(directory))}: previous files: "
                f"{_shown_names(left) or 'none'}; new files: "
                f"{_shown_names(new) or 'none'}."
            ) from failure
        for sibling, _target, _level in staged:
            try:
                os.unlink(sibling)
            except OSError:
                pass
        _sync_directory(directory)
        raise
    kept = []
    for backup, _target in backups:
        try:
            os.unlink(backup)
        except OSError:
            kept.append(backup)
    _sync_directory(directory)
    if kept:
        eprint(
            "WARNING: the identity was saved, but the backup(s) of the previous files "
            f"could not be removed from {sanitize_for_display(str(directory))}: "
            f"{_shown_names(kept)}. They hold the previous private key under the previous "
            "passphrase - remove them."
        )


def _copy_identity_file(target, backup, level, create_secure_file) -> None:
    """Copy ``target`` to a new ``backup`` where a hard link cannot be made (gitlab#419).

    The source is opened without following a link and has to be a regular
    file; the backup is created exclusively with the level of the target.

    Raises:
        OSError: If the source is no regular file or the copy fails.
    """
    # O_NONBLOCK: a FIFO planted at the name must not block the save in open()
    source = os.open(
        str(target),
        os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
    )
    try:
        if not stat.S_ISREG(os.fstat(source).st_mode):
            raise OSError("an identity file to back up is not a regular file")
        fd = create_secure_file(backup, level, exclusive=True)
        with os.fdopen(fd, "wb") as handle:
            while True:
                block = os.read(source, 1 << 16)
                if not block:
                    break
                handle.write(block)
            handle.flush()
            try:
                os.fsync(handle.fileno())
            except OSError:
                pass
    finally:
        os.close(source)


def _warn_about_leftover_identity_entries(directory) -> None:
    """Say, once per directory, that an interrupted save left files behind (gitlab#419)."""
    key = str(directory)
    if key in _warned_leftover_directories:
        return
    leftovers = _leftover_identity_entries(directory)
    if not leftovers:
        return
    _warned_leftover_directories.add(key)
    eprint(
        f"WARNING: {sanitize_for_display(key)} holds {len(leftovers)} file(s) an "
        f"interrupted identity save left behind: {_shown_names(leftovers)}. A '.bak' file "
        "holds a previous private key under its previous passphrase. They are removed by "
        "the next save of this identity; remove them yourself if none follows."
    )


@dataclass
class Identity:
    """
    User identity with encryption and signing keypairs.

    Attributes:
        name: Identity name (e.g., "alice")
        email: Optional email address
        fingerprint: SHA256 fingerprint of both public keys
        created_at: ISO 8601 timestamp
        encryption_algorithm: KEM algorithm (e.g., "ML-KEM-768")
        signing_algorithm: Signature algorithm (e.g., "ML-DSA-65")
        encryption_public_key: Public encryption key (bytes)
        encryption_private_key: Private encryption key (CryptoKey or None)
        signing_public_key: Public signing key (bytes)
        signing_private_key: Private signing key (CryptoKey or None)
        is_own_identity: True if we have private keys
        key_encryption_kdf: KDF used for private key encryption ("argon2id")

    Example:
        # Generate new identity
        identity = Identity.generate("alice", "alice@example.com", "passphrase")

        # Use with context manager for secure cleanup
        with identity:
            signature = sign_with_identity(identity, message)
    """

    name: str
    email: Optional[str]
    fingerprint: str
    created_at: str

    encryption_algorithm: str
    signing_algorithm: str

    encryption_public_key: bytes
    encryption_private_key: Optional[CryptoKey]

    signing_public_key: bytes
    signing_private_key: Optional[CryptoKey]

    is_own_identity: bool
    key_encryption_kdf: str = "argon2id"
    protection: Optional[IdentityProtection] = None  # HSM protection configuration

    @classmethod
    def generate(
        cls,
        name: str,
        email: Optional[str] = None,
        passphrase: Optional[str] = None,
        kem_algorithm: str = "ML-KEM-768",
        sig_algorithm: str = "ML-DSA-65",
        protection_level: ProtectionLevel = ProtectionLevel.PASSWORD_ONLY,
        hsm_slot: Optional[int] = None,
        require_touch: bool = True,
        hsm_type: str = "yubikey",
        pkcs11_lib_path: Optional[str] = None,
        piv_slot: Optional[int] = None,
        biometric: bool = False,
    ) -> "Identity":
        """
        Generate a new identity with fresh keypairs.

        Args:
            name: Identity name
            email: Optional email address
            passphrase: Passphrase to encrypt private keys (required for PASSWORD_ONLY or PASSWORD_AND_HSM)
            kem_algorithm: KEM algorithm for encryption
            sig_algorithm: Signature algorithm
            protection_level: Protection level (PASSWORD_ONLY, PASSWORD_AND_HSM, or HSM_ONLY)
            hsm_slot: HSM slot (None = auto-detect)
            require_touch: Whether an HSM touch/button press is required
            hsm_type: Which HSM the identity is bound to ("yubikey" default, or
                "onlykey"). Threaded into the protection service so the recorded
                config and the pepper derivation use the device the caller
                selected, not the yubikey default (gitlab#218).

        Returns:
            New Identity instance

        Raises:
            ValueError: If algorithm not supported
            RuntimeError: If key generation fails
            HSMNotAvailableError: If HSM required but not available
        """
        validate_identity_name(name)
        # The email is persisted, re-emitted verbatim by export_public() and
        # uploaded in a PublicKeyBundle — an unvalidated value here becomes
        # an attack on OTHER users' trust prompts (gitlab#172).
        validate_identity_email(email)
        logger.info(f"Generating identity '{name}' with {kem_algorithm} + {sig_algorithm}")

        try:
            # Generate encryption keypair (KEM)
            kem = PQCipher(kem_algorithm, quiet=True)
            enc_public_key, enc_private_key = kem.generate_keypair()

            # Generate signing keypair
            signer = PQCSigner(sig_algorithm, quiet=True)
            sig_public_key, sig_private_key = signer.generate_keypair()

            # Calculate fingerprint (v2: domain-separated, length-prefixed,
            # algorithm-bound — #98). Legacy v1 fingerprints on existing
            # identities keep verifying via check_fingerprint_consistency.
            fingerprint = calculate_fingerprint_v2(
                kem_algorithm, enc_public_key, sig_algorithm, sig_public_key
            )

            # Wrap private keys in CryptoKey for secure memory. generate_keypair()
            # returns immutable bytes, which secure_memzero() cannot wipe in
            # place (the former calls here only zeroed throwaway copies); the
            # originals are dropped right away and remain an unavoidable
            # residual until the allocator reuses the block (gitlab#329).
            enc_priv_crypto = CryptoKey(key_data=enc_private_key)
            del enc_private_key

            sig_priv_crypto = CryptoKey(key_data=sig_private_key)
            del sig_private_key

            # Create protection configuration
            protection = None
            if protection_level != ProtectionLevel.PASSWORD_ONLY:
                # PIV config is threaded into the service so create_protection_config
                # records it in the persisted HSMProtectionConfig, letting the
                # identity be unlocked later without re-supplying it (gitlab#218).
                protection_service = IdentityKeyProtectionService(
                    hsm_type=hsm_type,
                    pkcs11_lib_path=pkcs11_lib_path,
                    piv_slot=piv_slot,
                    biometric=biometric,
                )
                protection = protection_service.create_protection_config(
                    level=protection_level,
                    hsm_slot=hsm_slot,
                    require_touch=require_touch,
                )

            identity = cls(
                name=name,
                email=email,
                fingerprint=fingerprint,
                created_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                encryption_algorithm=kem_algorithm,
                signing_algorithm=sig_algorithm,
                encryption_public_key=enc_public_key,
                encryption_private_key=enc_priv_crypto,
                signing_public_key=sig_public_key,
                signing_private_key=sig_priv_crypto,
                is_own_identity=True,
                protection=protection,
            )

            logger.info(f"Generated identity '{name}' with fingerprint {fingerprint[:40]}...")
            return identity

        except Exception as e:
            logger.error(f"Failed to generate identity: {e}")
            raise IdentityError(f"Identity generation failed: {e}")

    @classmethod
    def load(
        cls,
        path: Path,
        passphrase: Optional[str] = None,
        load_private_keys: bool = True,
    ) -> "Identity":
        """
        Load identity from directory.

        Args:
            path: Path to identity directory
            passphrase: Passphrase to decrypt private keys
            load_private_keys: Whether to load private keys (requires passphrase)

        Returns:
            Identity instance

        Raises:
            IdentityNotFoundError: If identity directory not found
            ValueError: If passphrase required but not provided
        """
        if not path.exists():
            raise IdentityNotFoundError(f"Identity not found at {path}")

        _warn_about_leftover_identity_entries(path)

        # Load identity.json
        identity_json_path = path / "identity.json"
        if not identity_json_path.exists():
            raise IdentityNotFoundError(f"identity.json not found in {path}")

        # Bounded and explicit-UTF-8, like the import path: under the
        # supplied-store threat model a gigabyte or deeply nested
        # identity.json must not DoS `identity list`, and a locale-dependent
        # read would mangle a non-ASCII name or email (gitlab#172). Bounding
        # the read itself (not a stat() gate) also covers a symlink to a
        # huge file, /dev/zero, or a swap between check and open. The
        # validator's pre-parse depth scan guards json.loads' recursion.
        with open(identity_json_path, "r", encoding="utf-8") as f:
            raw = f.read(SecureJSONValidator.MAX_JSON_SIZE + 1)
        if len(raw) > SecureJSONValidator.MAX_JSON_SIZE:
            raise IdentityError(
                f"identity.json exceeds {SecureJSONValidator.MAX_JSON_SIZE} characters"
            )
        get_json_validator().validate_json_security(raw)
        data = json.loads(raw)

        # A stored identity file is untrusted display input too: with
        # --identity-store / OPENSSL_ENCRYPT_IDENTITY_STORE pointing at a
        # supplied directory (a shared contacts dir, an extracted archive),
        # these fields feed list/show and the TOFU key-change warning without
        # ever having passed an import-time check (gitlab#172). Validated
        # before the private-key KDF below, so a crafted file fails cheap.
        validate_identity_name(data["name"], stored=True)
        validate_identity_email(data.get("email"))
        validate_identity_fingerprint(data["fingerprint"])
        validate_identity_created_at(data["created_at"])
        validate_identity_algorithm(data["encryption_algorithm"], stored=True)
        validate_identity_algorithm(data["signing_algorithm"], stored=True)

        name = data["name"]
        logger.debug(f"Loading identity '{name}' from {path}")

        # Load protection configuration (for backward compatibility, assume PASSWORD_ONLY if not present)
        protection = None
        if "protection" in data:
            protection = IdentityProtection.from_dict(data["protection"])
        elif "version" in data and data["version"] >= 2:
            # Version 2+ should always have protection field
            logger.warning(
                f"Identity version {data['version']} missing protection field, assuming PASSWORD_ONLY"
            )
        # If no version or version 1, assume PASSWORD_ONLY (backward compatible)

        # Load public keys
        enc_pub_path = path / "encryption_public.pem"
        sig_pub_path = path / "signing_public.pem"

        enc_public_key = read_key_file(enc_pub_path)
        sig_public_key = read_key_file(sig_pub_path)

        # Fail closed if the stored fingerprint does not match the fingerprint
        # recomputed from the public keys just loaded (gitlab#230, scan F6/F7,
        # CWE-345). identity.json is untrusted under the supplied-store threat
        # model, and public keys are read from sibling .pem files, so a store
        # whose JSON claims a genuine fingerprint but whose .pem files hold
        # attacker keys would otherwise be shown/used under the forged
        # fingerprint. import_public already enforces this gate; load() must
        # too. list_identities catches this and routes the entry into its
        # skipped list rather than silently using it.
        #
        # Done here -- over the cheap PUBLIC keys, before the private-key KDF /
        # HSM unlock below -- so a crafted inconsistent store fails cheap and
        # cannot force an Argon2id derivation or an attacker-triggered YubiKey
        # touch before rejection (mirrors the early metadata validation above).
        # Dual-accept v2 and legacy v1, matching check_fingerprint_consistency.
        _recomputed_v2 = calculate_fingerprint_v2(
            data["encryption_algorithm"],
            enc_public_key,
            data["signing_algorithm"],
            sig_public_key,
        )
        _recomputed_v1 = calculate_fingerprint(enc_public_key + sig_public_key)
        if data["fingerprint"] not in (_recomputed_v2, _recomputed_v1):
            raise IdentityError(
                f"Fingerprint verification failed for identity "
                f"'{sanitize_for_display(name)}': the stored fingerprint does "
                f"not match the public keys on disk"
            )

        # Check if private keys exist
        enc_priv_path = path / "encryption_private.pem"
        sig_priv_path = path / "signing_private.pem"

        has_private_keys = enc_priv_path.exists() and sig_priv_path.exists()
        is_own_identity = has_private_keys

        # Load and decrypt private keys if requested
        enc_private_key = None
        sig_private_key = None

        if load_private_keys and has_private_keys:
            # Allow None passphrase for HSM_ONLY protection
            if not passphrase and (not protection or protection.level != ProtectionLevel.HSM_ONLY):
                raise ValueError("Passphrase required to load private keys")

            # Load encrypted private keys
            enc_priv_encrypted = read_key_file(enc_priv_path)
            sig_priv_encrypted = read_key_file(sig_priv_path)

            # Decrypt private keys (pass protection and identity name)
            enc_private_key = _decrypt_private_key(
                enc_priv_encrypted,
                passphrase,
                protection,
                name,
                key_purpose="encryption",
            )
            sig_private_key = _decrypt_private_key(
                sig_priv_encrypted,
                passphrase,
                protection,
                name,
                key_purpose="signing",
            )

        identity = cls(
            name=name,
            email=data.get("email"),
            fingerprint=data["fingerprint"],
            created_at=data["created_at"],
            encryption_algorithm=data["encryption_algorithm"],
            signing_algorithm=data["signing_algorithm"],
            encryption_public_key=enc_public_key,
            encryption_private_key=enc_private_key,
            signing_public_key=sig_public_key,
            signing_private_key=sig_private_key,
            is_own_identity=is_own_identity,
            key_encryption_kdf=data.get("key_encryption_kdf", "argon2id"),
            protection=protection,
        )

        logger.info(
            f"Loaded identity '{name}' (private_keys={has_private_keys and load_private_keys})"
        )
        return identity

    def save(
        self,
        path: Path,
        passphrase: Optional[str] = None,
        overwrite: bool = False,
    ) -> None:
        """
        Save identity to directory.

        Args:
            path: Path to identity directory (will be created)
            passphrase: Passphrase to encrypt private keys
            overwrite: Allow overwriting existing identity

        Raises:
            IdentityExistsError: If identity exists and overwrite=False
            ValueError: If private keys exist but no passphrase provided
        """
        if path.exists() and not overwrite:
            raise IdentityExistsError(f"Identity already exists at {path}")

        # Create directory with secure permissions
        from openssl_encrypt.modules.file_permissions import (
            PermissionLevel,
            create_secure_directory,
            create_secure_file,
        )

        if overwrite and path.exists():
            # create_secure_directory uses exist_ok=True, just ensure permissions
            create_secure_directory(path, level=PermissionLevel.OWNER_FULL)
        else:
            create_secure_directory(path, level=PermissionLevel.OWNER_FULL)

        logger.debug(f"Saving identity '{self.name}' to {path}")

        # Save identity.json
        identity_data = {
            "version": 2 if self.protection else 1,  # Version 2 if HSM protection used
            "name": self.name,
            "email": self.email,
            "fingerprint": self.fingerprint,
            "created_at": self.created_at,
            "encryption_algorithm": self.encryption_algorithm,
            "signing_algorithm": self.signing_algorithm,
            "key_encryption_kdf": self.key_encryption_kdf,
            "is_own_identity": self.is_own_identity,
        }

        # Add protection configuration if present
        if self.protection:
            identity_data["protection"] = self.protection.to_dict()

        # gitlab#419: everything that can fail - the key derivation and any
        # hardware-token work for BOTH private keys - happens before a single
        # file of the identity is touched; then every file is written to an
        # exclusively created sibling and the siblings are renamed into
        # place, private keys first and identity.json last. The new private
        # keys belong to the NEW identity.json (its protection block carries
        # their salts), so a failure between the renames is rolled back from
        # backups of the previous files: the identity is either the old one
        # or the new one, never a mix (_replace_identity_files).
        files = []  # (target, bytes, level) in the order they are renamed
        if self.encryption_private_key or self.signing_private_key:
            # Allow None passphrase for HSM_ONLY protection
            if not passphrase and (
                not self.protection or self.protection.level != ProtectionLevel.HSM_ONLY
            ):
                raise ValueError("Passphrase required to save private keys")

            if self.encryption_private_key:
                files.append(
                    (
                        path / "encryption_private.pem",
                        _encrypt_private_key(
                            self.encryption_private_key.get_bytes(),
                            passphrase,
                            self.protection,
                            self.name,
                            key_purpose="encryption",
                        ),
                        PermissionLevel.OWNER_ONLY,
                    )
                )

            if self.signing_private_key:
                files.append(
                    (
                        path / "signing_private.pem",
                        _encrypt_private_key(
                            self.signing_private_key.get_bytes(),
                            passphrase,
                            self.protection,
                            self.name,
                            key_purpose="signing",
                        ),
                        PermissionLevel.OWNER_ONLY,
                    )
                )

        files.append(
            (
                path / "encryption_public.pem",
                self.encryption_public_key,
                PermissionLevel.OWNER_WRITE_PUBLIC_READ,
            )
        )
        files.append(
            (
                path / "signing_public.pem",
                self.signing_public_key,
                PermissionLevel.OWNER_WRITE_PUBLIC_READ,
            )
        )
        files.append(
            (
                path / "identity.json",
                json.dumps(identity_data, indent=2).encode("utf-8"),
                PermissionLevel.OWNER_ONLY,
            )
        )
        _replace_identity_files(files, create_secure_file)

        logger.info(f"Saved identity '{self.name}' to {path}")

    def export_public(self) -> Dict:
        """
        Export only public keys as dictionary.

        Returns:
            Dictionary with public keys and metadata

        Note:
            This is suitable for sharing with others.
            Private keys are never included.
        """
        return {
            "name": self.name,
            "email": self.email,
            "fingerprint": self.fingerprint,
            "created_at": self.created_at,
            "encryption_algorithm": self.encryption_algorithm,
            "signing_algorithm": self.signing_algorithm,
            "encryption_public_key": base64.b64encode(self.encryption_public_key).decode(),
            "signing_public_key": base64.b64encode(self.signing_public_key).decode(),
        }

    @classmethod
    def import_public(cls, data: Dict) -> "Identity":
        """
        Import identity from public key export.

        Args:
            data: Dictionary from export_public()

        Returns:
            Identity instance (without private keys)

        Raises:
            IdentityError: If name is invalid or fingerprint doesn't match keys
        """
        validate_identity_name(data["name"])
        # email was the one field taken raw from the document (gitlab#172):
        # printed straight to the terminal directly above the Fingerprint:
        # line, it could carry ANSI escapes forging the only authenticity
        # readout this design has. fingerprint and created_at get the same
        # treatment — both are displayed adjacent to it.
        validate_identity_email(data.get("email"))
        validate_identity_fingerprint(data["fingerprint"])
        validate_identity_created_at(data["created_at"])
        validate_identity_algorithm(data["encryption_algorithm"])
        validate_identity_algorithm(data["signing_algorithm"])
        identity = cls(
            name=data["name"],
            email=data.get("email"),
            fingerprint=data["fingerprint"],
            created_at=data["created_at"],
            encryption_algorithm=data["encryption_algorithm"],
            signing_algorithm=data["signing_algorithm"],
            encryption_public_key=decode_key_field(
                data["encryption_public_key"], "encryption_public_key"
            ),
            encryption_private_key=None,
            signing_public_key=decode_key_field(data["signing_public_key"], "signing_public_key"),
            signing_private_key=None,
            is_own_identity=False,
        )
        # Verify fingerprint matches the actual public keys to detect tampering
        if not identity.check_fingerprint_consistency():
            # The name has passed validate_identity_name by here, so it is
            # regex-clean today — sanitized anyway so a future reordering of
            # these checks cannot silently reopen the escape channel.
            raise IdentityError(
                f"Fingerprint verification failed for imported identity "
                f"'{sanitize_for_display(data['name'])}': "
                f"the fingerprint does not match the public keys"
            )
        return identity

    def calculate_fingerprint(self) -> str:
        """
        (Re)calculate the current-format (v2) fingerprint from public keys.

        Returns:
            SHA256 fingerprint with colons
        """
        return calculate_fingerprint_v2(
            self.encryption_algorithm,
            self.encryption_public_key,
            self.signing_algorithm,
            self.signing_public_key,
        )

    def _calculate_fingerprint_legacy(self) -> str:
        """(Re)calculate the legacy v1 fingerprint (bare key concatenation).

        Kept only so identities minted before the v2 scheme (#98) keep
        verifying; new fingerprints are always v2.
        """
        combined_keys = self.encryption_public_key + self.signing_public_key
        return calculate_fingerprint(combined_keys)

    def check_fingerprint_consistency(self) -> bool:
        """
        Check that the stored fingerprint matches the fingerprint recomputed
        from this identity's own public keys.

        SECURITY NOTE (M8): this proves only INTERNAL CONSISTENCY of a bundle
        (the fingerprint field matches the keys it ships with), NOT
        AUTHENTICITY. It does not establish that the keys belong to the named
        party - an attacker can hand you a bundle with their own keys and a
        matching fingerprint. Authenticity is provided by TOFU pinning
        (IdentityStore.add_identity refuses a key change) and, for sender
        verification, by signature checks.

        Returns:
            True if the stored and recomputed fingerprints match.
        """
        # Dual-accept (#98): new identities carry v2 fingerprints; bundles
        # exported before the v2 scheme carry v1. Either matching its own
        # recomputation proves internal consistency.
        if self.fingerprint == self.calculate_fingerprint():
            return True
        return self.fingerprint == self._calculate_fingerprint_legacy()

    def verify_fingerprint(self) -> bool:
        """Deprecated alias for check_fingerprint_consistency() (M8).

        The old name implied authenticity verification; it only checks internal
        consistency. Kept for backward compatibility.
        """
        return self.check_fingerprint_consistency()

    def __enter__(self):
        """Context manager entry - returns self"""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit - secure cleanup of private keys"""
        if self.encryption_private_key:
            self.encryption_private_key.clear()
        if self.signing_private_key:
            self.signing_private_key.clear()

    def __repr__(self):
        return (
            f"Identity(name='{self.name}', "
            f"email='{self.email}', "
            f"fingerprint='{self.fingerprint[:20]}...', "
            f"has_private_keys={self.is_own_identity})"
        )


class IdentityStore:
    """
    Manages collection of identities.

    Directory structure:
        ~/.openssl_encrypt/identities/
        ├── alice/           # Own identity
        ├── bob/             # Own identity
        └── contacts/        # Other people's public keys
            └── charlie/

    Example:
        store = IdentityStore()
        identities = store.list_identities()

        alice = store.get_by_name("alice")
        bob = store.get_by_fingerprint("3a:4b:...")
    """

    def __init__(self, base_path: Optional[Path] = None):
        """
        Initialize identity store.

        Args:
            base_path: Custom base path (default: ~/.openssl_encrypt/identities/)
        """
        if base_path:
            self.base_path = Path(base_path)
        else:
            home = Path.home()
            self.base_path = home / ".openssl_encrypt" / "identities"

        self.contacts_path = self.base_path / "contacts"

        # Create directories if they don't exist
        self.base_path.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.contacts_path.mkdir(parents=True, exist_ok=True, mode=0o700)

    def list_identities(
        self, include_contacts: bool = True, skipped: Optional[List[Dict]] = None
    ) -> List[Identity]:
        """
        List all identities.

        Args:
            include_contacts: Include contacts (public keys only)
            skipped: Optional list that receives one
                ``{"entry": name, "reason": message}`` dict per store entry
                that failed to load. Callers that present this listing as
                complete — the GUI's recipient and signer pickers — need to
                know an entry is missing rather than silently omitting a
                recipient or reporting an identity as deleted (gitlab#183).

        Returns:
            List of Identity instances
        """
        identities = []

        # Own identities (with private keys)
        for item in self.base_path.iterdir():
            if item.is_dir() and item.name != "contacts":
                try:
                    identity = Identity.load(item, load_private_keys=False)
                    identities.append(identity)
                except Exception as e:
                    # item is a directory name — attacker-controlled in the supplied-
                    # store threat model, and control characters are legal in
                    # POSIX filenames (gitlab#172).
                    logger.warning(
                        f"Failed to load identity from "
                        f"{sanitize_for_display(item.name)}: {sanitize_for_display(e)}"
                    )
                    if skipped is not None:
                        skipped.append({"entry": item.name, "reason": str(e)})

        # Contacts (public keys only)
        if include_contacts:
            for item in self.contacts_path.iterdir():
                if item.is_dir():
                    try:
                        identity = Identity.load(item, load_private_keys=False)
                        identities.append(identity)
                    except Exception as e:
                        logger.warning(
                            f"Failed to load contact from "
                            f"{sanitize_for_display(item.name)}: {sanitize_for_display(e)}"
                        )
                        if skipped is not None:
                            skipped.append({"entry": item.name, "reason": str(e)})

        return identities

    def get_by_name(
        self,
        name: str,
        passphrase: Optional[str] = None,
        load_private_keys: bool = False,
    ) -> Optional[Identity]:
        """
        Get identity by name.

        Args:
            name: Identity name
            passphrase: Passphrase for private key decryption
            load_private_keys: Whether to load private keys

        Returns:
            Identity or None if not found
        """
        validate_identity_name(name, stored=True)

        # is_dir(), not exists(): a stray file or dangling symlink at this
        # path must not shadow a real contact behind it (gitlab#173).
        path = self.base_path / name
        if path.is_dir():
            return Identity.load(path, passphrase, load_private_keys)

        # Check contacts
        contact_path = self.contacts_path / name
        if contact_path.is_dir():
            return Identity.load(contact_path, passphrase, load_private_keys)

        return None

    def get_by_fingerprint(
        self,
        fingerprint: str,
        passphrase: Optional[str] = None,
        load_private_keys: bool = False,
    ) -> Optional[Identity]:
        """
        Get identity by fingerprint.

        Args:
            fingerprint: The FULL fingerprint to match (M8: prefix matching was
                removed - an empty/short prefix used to silently resolve to the
                first stored identity, a real identity-confusion risk).
            passphrase: Passphrase for private key decryption
            load_private_keys: Whether to load private keys

        Returns:
            Identity or None if not found

        Raises:
            IdentityError: If the fingerprint is empty.
            IdentityAmbiguousError: If more than one identity matches (only
                possible on a genuine fingerprint collision).
        """
        # M8: require a non-empty full fingerprint and match exactly. The old
        # `startswith` allowed "" (matches the first identity) and short,
        # ambiguous prefixes.
        if not fingerprint or not fingerprint.strip():
            raise IdentityError("A full fingerprint is required for lookup (empty given)")

        matches = [
            identity
            for identity in self.list_identities(include_contacts=True)
            if identity.fingerprint == fingerprint
        ]
        if not matches:
            return None
        if len(matches) > 1:
            raise IdentityAmbiguousError(
                f"Fingerprint {fingerprint} matches {len(matches)} identities; refusing to guess"
            )

        identity = matches[0]
        # Reload with private keys if requested
        if load_private_keys and passphrase:
            path = self.base_path / identity.name
            if not path.exists():
                path = self.contacts_path / identity.name
            reloaded = Identity.load(path, passphrase, load_private_keys)
            # gitlab#419: the name was only the way back to the files (an own
            # identity can shadow a contact of the same name): what is
            # returned has to carry the fingerprint that was asked for
            if reloaded.fingerprint != fingerprint:
                raise IdentityError(
                    "The identity found for this fingerprint could not be reloaded "
                    "unambiguously (another identity of the same name was loaded)"
                )
            return reloaded
        return identity

    def add_identity(
        self,
        identity: Identity,
        passphrase: Optional[str] = None,
        overwrite: bool = False,
        allow_key_change: bool = False,
    ) -> None:
        """
        Add identity to store.

        Args:
            identity: Identity to add
            passphrase: Passphrase for private key encryption
            overwrite: Allow overwriting existing identity (same name)
            allow_key_change: Allow replacing an EXISTING identity's keys with
                DIFFERENT keys (a fingerprint change). Required in addition to
                overwrite for the key-substitution case - a plain overwrite
                must not silently re-pin a contact to a different key (M8).

        Raises:
            IdentityExistsError: If identity exists and overwrite=False
            IdentityKeyChangedError: If an identity with this name exists, its
                stored fingerprint differs from the new one, and
                allow_key_change is False (TOFU pinning).
        """
        validate_identity_name(identity.name)

        if identity.is_own_identity:
            path = self.base_path / identity.name
            shadowed = self.contacts_path / identity.name
            kinds = ("own identity", "contact")
        else:
            path = self.contacts_path / identity.name
            shadowed = self.base_path / identity.name
            kinds = ("contact", "own identity")

        # gitlab#173: get_by_name resolves base_path/<name> before
        # contacts/<name>, so storing the two kinds under one name creates a
        # SHADOW -- invisible while both exist, and a key substitution the
        # moment the shadowing entry is deleted.
        #
        # Checked BEFORE the TOFU dialogue below: for a contact bundle named
        # after an own identity the key-change prompt would otherwise present
        # the user's OWN fingerprint as a "pinned contact" key and ask them to
        # accept replacing it, only for this check to refuse afterwards.
        #
        # Deliberately NOT folded into that dialogue: it gates a changed KEY,
        # is designed to be passable with --allow-key-change, and does not
        # fire at all when the fingerprints happen to match. A name collision
        # across the two kinds must fail closed on its own.
        #
        # Accepted residual: this is a check-then-write with no lock, so two
        # concurrent writers can both pass it. The store has no locking
        # anywhere, and an attacker who can write to it needs no race; the
        # collision is reported by find_shadowed_names() if it ever occurs.
        if shadowed.is_dir():
            raise IdentityNamespaceCollisionError(
                f"Cannot store {kinds[0]} '{sanitize_for_display(identity.name)}': "
                f"a {kinds[1]} of that name already exists. One name resolves to "
                f"one key, so storing both would let the hidden one take over "
                f"if the other is removed. Delete or rename the existing entry "
                f"first."
            )

        # M8: TOFU key-change detection. If a contact/identity with this name is
        # already pinned, compare the stored key fingerprint to the incoming
        # one. A different fingerprint is a key substitution and must be
        # accepted deliberately - even with overwrite=True.
        #
        # gitlab#230 (F7): compare RECOMPUTED fingerprints, not the stored
        # `fingerprint` fields. Comparing the JSON-claimed values let an impostor
        # forge its `fingerprint` to equal the pinned contact's and slip a
        # key substitution past the gate; recomputing from the actual public
        # keys binds the decision to the keys. It also avoids a false positive
        # when a legacy-v1 pinned entry is re-imported with a v2 fingerprint for
        # the same keys (both recompute to the same v2 value).
        if not allow_key_change:
            existing = self.get_by_name(identity.name)
            if existing is not None:
                existing_fp = existing.calculate_fingerprint()
                incoming_fp = identity.calculate_fingerprint()
                if existing_fp != incoming_fp:
                    raise IdentityKeyChangedError(identity.name, existing_fp, incoming_fp)

        identity.save(path, passphrase, overwrite)

    def find_shadowed_names(self) -> List[str]:
        """Names that exist as BOTH an own identity and a contact.

        add_identity refuses to create these (gitlab#173), but a store
        written before that rule can already contain one, where it is
        invisible: get_by_name resolves the own identity and the contact
        never appears, until the own identity is deleted. Callers that
        present the store to a user should surface these rather than show
        two identically named entries with no disambiguation.

        Returns:
            Sorted list of colliding names (usually empty).
        """
        if not self.base_path.is_dir() or not self.contacts_path.is_dir():
            return []
        own = {
            p.name for p in self.base_path.iterdir() if p.is_dir() and p.name != _CONTACTS_DIR_NAME
        }
        contacts = {p.name for p in self.contacts_path.iterdir() if p.is_dir()}
        return sorted(own & contacts)

    def has_misplaced_container_entry(self) -> bool:
        """Whether an identity was written INTO the contacts container.

        Possible on stores predating the reserved-name rule: such an entry is
        invisible to list_identities (which skips the container) yet
        resolvable by get_by_name, and it cannot be removed with
        `identity delete` because the name is now refused -- deleting it that
        way would take every pinned contact with it. Reported separately from
        a real name collision, because the remedy is different: move or
        delete the files by hand (gitlab#173).

        Returns:
            True if the contacts container itself holds an identity.json.
        """
        return (self.contacts_path / "identity.json").is_file()

    def describe_name(self, name: str) -> List[Dict]:
        """Describe every store entry using this name, both kinds.

        get_by_name deliberately resolves the own identity first, which is
        what hides a shadowed contact; a caller about to DELETE a name has to
        see both (gitlab#173).

        Args:
            name: Identity name.

        Returns:
            List of ``{"kind": "own"|"contact", "fingerprint": str}``, own
            first; empty if the name is not present.
        """
        validate_identity_name(name, stored=True)
        entries: List[Dict] = []
        for kind, path in (
            ("own", self.base_path / name),
            ("contact", self.contacts_path / name),
        ):
            if not path.is_dir():
                continue
            try:
                identity = Identity.load(path, passphrase=None, load_private_keys=False)
                fingerprint = identity.fingerprint
            except Exception as exc:  # unreadable entry still has to be shown
                fingerprint = f"<unreadable: {exc}>"
            entries.append({"kind": kind, "fingerprint": fingerprint})
        return entries

    def delete_identity(self, name: str, kind: str = "both") -> List[str]:
        """
        Delete identity from store.

        Args:
            name: Identity name
            kind: Which entry to remove -- "own", "contact", or "both"
                (default). A store written before gitlab#173 can hold the
                same name as both, and the caller must be able to keep one:
                removing an own identity destroys its private keys, and
                removing a contact drops its TOFU pin.

        Returns:
            The kinds actually removed, e.g. ``["own"]`` or
            ``["own", "contact"]``; empty if the name was not found.
        """
        import shutil

        validate_identity_name(name, stored=True)

        if kind not in ("own", "contact", "both"):
            raise ValueError(f"kind must be 'own', 'contact' or 'both', not {kind!r}")

        # Default removes BOTH locations, not just the first one found
        # (gitlab#173): a store written before the namespace rule can already
        # contain a shadow, and deleting only the own identity would silently
        # promote the shadowed contact's keys under a name the user still
        # trusts -- the substitution this deletion is often performed to
        # prevent. The caller can still keep one side deliberately, which is
        # what the CLI offers once it has shown the user both fingerprints.
        path = self.base_path / name
        contact_path = self.contacts_path / name
        removed: List[str] = []

        if kind in ("own", "both") and path.is_dir():
            shutil.rmtree(path)
            logger.info(f"Deleted identity '{sanitize_for_display(name)}'")
            removed.append("own")

        if kind in ("contact", "both") and contact_path.is_dir():
            if removed:
                logger.warning(
                    f"Removed a shadowed contact that shared the name "
                    f"'{sanitize_for_display(name)}' (gitlab#173)"
                )
            shutil.rmtree(contact_path)
            logger.info(f"Deleted contact '{sanitize_for_display(name)}'")
            removed.append("contact")

        return removed

    def identity_exists(self, name: str) -> bool:
        """
        Check if identity exists.

        Args:
            name: Identity name

        Returns:
            True if identity exists
        """
        validate_identity_name(name, stored=True)
        path = self.base_path / name
        contact_path = self.contacts_path / name
        return path.exists() or contact_path.exists()

    def find_by_fingerprints(self, fingerprints: List[str]) -> List[Identity]:
        """
        Find identities that match any of the given fingerprints.
        Returns only own identities (with private keys).

        Args:
            fingerprints: List of fingerprints to search for

        Returns:
            List of matching Identity objects (without private keys loaded)
        """
        matches = []
        for identity in self.list_identities(include_contacts=False):
            if identity.fingerprint in fingerprints:
                matches.append(identity)
        return matches


def _encrypt_private_key(
    private_key: bytes,
    passphrase: Optional[str],
    protection: Optional[IdentityProtection] = None,
    identity_name: str = "",
    key_purpose: str = "",
) -> bytes:
    """
    Encrypt private key for at-rest storage.

    Supports both legacy password-only encryption and HSM-based protection.

    Format (legacy): [salt:16][nonce:12][ciphertext][tag:16]
    Format (HSM): [nonce:12][ciphertext][tag:16] (salt stored in protection config)

    Args:
        private_key: Private key bytes
        passphrase: Passphrase for encryption (None for HSM_ONLY)
        protection: Optional protection configuration (None = legacy PASSWORD_ONLY)
        identity_name: Identity name (required for HSM challenge)

    Returns:
        Encrypted private key
    """
    if not ARGON2_AVAILABLE:
        raise RuntimeError("argon2-cffi required for private key encryption")

    # Use HSM protection service if configured. The service must be built for
    # the device the identity is bound to (its recorded hsm_type), not the
    # yubikey default -- otherwise an OnlyKey identity would derive its pepper
    # from the YubiKey plugin (gitlab#218). Legacy configs without a type fall
    # back to "yubikey" for backward compatibility.
    if protection and protection.level != ProtectionLevel.PASSWORD_ONLY:
        _hc = protection.hsm_config
        hsm_type = _hc.hsm_type if _hc else "yubikey"
        # Rebuild with the PIV config persisted at create time, so a PIV
        # identity unlocks without the flags being re-supplied (gitlab#218).
        protection_service = IdentityKeyProtectionService(
            hsm_type=hsm_type,
            pkcs11_lib_path=(_hc.pkcs11_lib_path if _hc else None),
            piv_slot=(_hc.piv_slot if _hc else None),
            biometric=(_hc.biometric if _hc else False),
        )
        return protection_service.encrypt_private_key(
            private_key_data=private_key,
            password=passphrase,
            protection=protection,
            identity_name=identity_name,
            key_purpose=key_purpose,
        )

    # Legacy password-only encryption (backward compatible)
    if not passphrase:
        raise ValueError("Passphrase required for PASSWORD_ONLY encryption")

    # Generate salt
    salt = secrets.token_bytes(16)

    # Derive key with Argon2id. The KDF returns immutable bytes (an unavoidable
    # residual); wrap it in a bytearray at once so the copy we work with can be
    # wiped in place - secure_memzero(bytes) was a dead wipe (gitlab#329).
    key = bytearray(
        argon2.low_level.hash_secret_raw(
            secret=passphrase.encode("utf-8"),
            salt=salt,
            time_cost=3,
            memory_cost=65536,  # 64 MB
            parallelism=4,
            hash_len=32,
            type=argon2.low_level.Type.ID,
        )
    )

    # Build AAD to bind ciphertext to identity and key purpose
    aad = (
        f"identity:{identity_name}:purpose:{key_purpose}".encode("utf-8")
        if identity_name and key_purpose
        else None
    )

    try:
        # Encrypt with AES-256-GCM (AESGCM copies the key into its own state;
        # the bytearray is wiped below - gitlab#329)
        nonce = secrets.token_bytes(12)
        cipher = AESGCM(key)
        ciphertext = cipher.encrypt(nonce, private_key, aad)
    finally:
        # Clean sensitive data (real in-place wipe: key is a bytearray)
        secure_memzero(key)

    # Return: salt + nonce + ciphertext (includes tag)
    return salt + nonce + ciphertext


def _decrypt_private_key(
    encrypted_data: bytes,
    passphrase: Optional[str],
    protection: Optional[IdentityProtection] = None,
    identity_name: str = "",
    key_purpose: str = "",
) -> CryptoKey:
    """
    Decrypt private key from at-rest storage.

    Supports both legacy password-only encryption and HSM-based protection.

    Args:
        encrypted_data: Encrypted private key
        passphrase: Passphrase for decryption (None for HSM_ONLY)
        protection: Optional protection configuration (None = legacy PASSWORD_ONLY)
        identity_name: Identity name (required for HSM challenge)

    Returns:
        CryptoKey with decrypted private key

    Raises:
        ValueError: If decryption fails
        InvalidCredentialsError: If password or HSM response invalid
    """
    if not ARGON2_AVAILABLE:
        raise RuntimeError("argon2-cffi required for private key decryption")

    # Use HSM protection service if configured, built for the device the
    # identity is bound to (its recorded hsm_type), not the yubikey default --
    # otherwise an OnlyKey identity would try to derive its pepper from the
    # YubiKey plugin and never unlock (gitlab#218). Legacy configs without a
    # type fall back to "yubikey".
    if protection and protection.level != ProtectionLevel.PASSWORD_ONLY:
        _hc = protection.hsm_config
        hsm_type = _hc.hsm_type if _hc else "yubikey"
        # Rebuild with the PIV config persisted at create time, so a PIV
        # identity unlocks without the flags being re-supplied (gitlab#218).
        protection_service = IdentityKeyProtectionService(
            hsm_type=hsm_type,
            pkcs11_lib_path=(_hc.pkcs11_lib_path if _hc else None),
            piv_slot=(_hc.piv_slot if _hc else None),
            biometric=(_hc.biometric if _hc else False),
        )
        try:
            private_key_bytes = protection_service.decrypt_private_key(
                encrypted_data=encrypted_data,
                password=passphrase,
                protection=protection,
                identity_name=identity_name,
                key_purpose=key_purpose,
            )
            # decrypt_private_key hands back a bytearray copy; CryptoKey copies
            # it into locked memory, then the bytearray is wiped in place
            # (gitlab#329). The AEAD's own bytes output is the one residual.
            try:
                crypto_key = CryptoKey(key_data=private_key_bytes)
            finally:
                secure_memzero(private_key_bytes)
            return crypto_key
        except InvalidCredentialsError:
            raise ValueError("Failed to decrypt private key: Invalid password or HSM response")

    # Legacy password-only decryption (backward compatible)
    if not passphrase:
        raise ValueError("Passphrase required for PASSWORD_ONLY decryption")

    if len(encrypted_data) < 28:  # 16 salt + 12 nonce
        raise ValueError("Invalid encrypted private key format")

    # Extract components
    salt = encrypted_data[:16]
    nonce = encrypted_data[16:28]
    ciphertext = encrypted_data[28:]

    # Derive key with Argon2id - wrapped in a bytearray immediately so the
    # wipe below is a real in-place wipe (gitlab#329); the KDF's bytes output
    # is an unavoidable residual.
    key = bytearray(
        argon2.low_level.hash_secret_raw(
            secret=passphrase.encode("utf-8"),
            salt=salt,
            time_cost=3,
            memory_cost=65536,
            parallelism=4,
            hash_len=32,
            type=argon2.low_level.Type.ID,
        )
    )

    try:
        # Decrypt with AES-256-GCM
        cipher = AESGCM(key)

        # Build AAD to bind ciphertext to identity and key purpose
        aad = (
            f"identity:{identity_name}:purpose:{key_purpose}".encode("utf-8")
            if identity_name and key_purpose
            else None
        )

        # Try with AAD first (new format), fall back to no-AAD (legacy)
        try:
            if aad:
                private_key_bytes = bytearray(cipher.decrypt(nonce, ciphertext, aad))
            else:
                private_key_bytes = bytearray(cipher.decrypt(nonce, ciphertext, None))
        except Exception:
            if aad:
                # Legacy key encrypted without AAD — fall back
                private_key_bytes = bytearray(cipher.decrypt(nonce, ciphertext, None))
            else:
                raise

        # Wrap in CryptoKey for secure memory (it copies into locked memory),
        # then wipe the bytearray copy in place - a real wipe now (gitlab#329).
        # AESGCM.decrypt's own bytes output is the one unavoidable residual.
        try:
            crypto_key = CryptoKey(key_data=private_key_bytes)
        finally:
            secure_memzero(private_key_bytes)

        return crypto_key

    except Exception as e:
        raise ValueError(f"Failed to decrypt private key: {e}")
    finally:
        # Real in-place wipe on every path (key is a bytearray)
        secure_memzero(key)


def resolve_recipients_with_self(recipients: list, sender, enabled: bool = True) -> list:
    """Resolve the recipient list for an asymmetric encryption (encrypt-to-self).

    Feature #6: when encrypting *for* one or more recipients, the sender's own
    identity is added as an additional recipient so the sender can later
    decrypt their own outbound file. This avoids a common data-loss footgun
    where the sender keeps the ciphertext but can no longer read it.

    The sender is appended only when ``enabled`` is true and the sender is not
    already an explicit recipient (matched by fingerprint, so no duplicate KEM
    slot is created). The input ``recipients`` list is never mutated.

    Args:
        recipients: Recipient identities (each exposing a ``fingerprint``
            attribute).
        sender: The sender identity (exposing a ``fingerprint`` attribute), or
            ``None``.
        enabled: Whether encrypt-to-self is active (default ``True``).

    Returns:
        A new list of recipients, with the sender appended when applicable.
    """
    result = list(recipients)
    if not enabled or sender is None:
        return result
    if any(getattr(r, "fingerprint", None) == sender.fingerprint for r in result):
        return result
    result.append(sender)
    return result


if __name__ == "__main__":
    # Simple test
    eprint("Testing Identity Management...")

    # Generate identity
    identity = Identity.generate("test_user", "test@example.com", "test_passphrase")
    eprint(f"Generated: {identity}")
    eprint(f"Fingerprint: {identity.fingerprint}")

    # Test fingerprint verification
    assert identity.verify_fingerprint(), "Fingerprint verification failed"
    eprint("✓ Fingerprint verified")

    # Test context manager
    with identity:
        eprint("✓ Context manager works")

    eprint("\nAll tests passed!")
