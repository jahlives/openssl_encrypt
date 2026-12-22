#!/usr/bin/env python3
"""
Command-line interface for PQC keystore
"""

import argparse
import base64
import contextlib
import datetime
import errno
import getpass
import hashlib
import hmac
import io
import json
import logging
import os
import secrets
import stat
import sys
import threading
import time
import uuid
from enum import Enum
from typing import Any, Dict, Iterator, List, Optional, Tuple

try:
    import fcntl
except ImportError:  # no advisory file locks on this platform (Windows)
    fcntl = None

logger = logging.getLogger(__name__)

from .crypt_errors import (
    KeyNotFoundError,
    KeystoreCorruptedError,
    KeystoreError,
    KeystoreIntegrityError,
    KeystorePasswordError,
    KeystoreVersionError,
)
from .crypt_utils import PasswordFileUnreadable, eprint, password_file_text, sanitize_for_display
from .secure_memory import SecureBytes, secure_memzero

# Keystore paths already reported as readable by others (one warning per path).
_EXPOSED_KEYSTORES_REPORTED: set = set()


def _warn_if_keystore_is_exposed(keystore_path: str) -> None:
    """Warn when other users of the system can read the keystore file.

    The keys in a keystore are encrypted under the master password, so this is
    a warning and never a refusal (gitlab#339): a readable file hands everyone
    on the system an offline attack on that password.

    Args:
        keystore_path: Path of the keystore file about to be loaded.
    """
    if os.name != "posix":
        return
    try:
        mode = os.stat(keystore_path).st_mode
    except OSError:
        return
    if not mode & 0o077 or keystore_path in _EXPOSED_KEYSTORES_REPORTED:
        return
    _EXPOSED_KEYSTORES_REPORTED.add(keystore_path)
    print(
        f"WARNING: keystore '{sanitize_for_display(str(keystore_path))}' is accessible to "
        f"other users (mode {mode & 0o777:03o}); restrict it (chmod 600).",
        file=sys.stderr,
    )


_SHOWN_MAX = 200


def _shown(value: object) -> str:
    """Escape a value read from a keystore file for terminal display.

    Args:
        value: Any value taken from the keystore document.

    Returns:
        The value as text with terminal control sequences escaped. A value
        longer than 200 characters is cut and the cut is marked with the number
        of characters left out and a short SHA-256 fingerprint of the whole
        value, so a shortened key ID is recognisable as such and two long
        values that share their beginning and their length still print
        differently (gitlab#385). ``--json`` shows every value in full.
    """
    text = str(value)
    hidden = len(text) - _SHOWN_MAX
    if hidden > 0:
        fingerprint = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:8]
        return (
            f"{sanitize_for_display(text[:_SHOWN_MAX])}...(+{hidden} chars, sha256:{fingerprint})"
        )
    return sanitize_for_display(text)


# --- serialising writers of one keystore file (gitlab#382) -----------------

# How long a writer waits for another process that holds the keystore lock.
# The lock is held across one read-modify-write, i.e. at most a few key
# derivations; a holder that died releases it (flock is tied to the process).
KEYSTORE_LOCK_TIMEOUT = 120.0

_STATE_UNKNOWN = object()
_PROCESS_LOCKS: Dict[str, Dict[str, Any]] = {}
_PROCESS_LOCKS_GUARD = threading.Lock()


class KeystoreChangedError(KeystoreError):
    """The keystore file changed on disk after this object read it."""

    REASON = (
        "the keystore file was changed by another process after it was read; "
        "nothing was written - run the command again"
    )

    def __init__(self) -> None:
        super().__init__(self.REASON)


class KeystorePathError(KeystoreError):
    """The keystore path cannot be used as it is (gitlab#405).

    It leads through a linked directory somebody else controls, or to
    something that is not a regular file.
    """

    # the text is what the user has to act on: shown without --debug as well
    # (a path and fixed wording; never content of the keystore)
    ALWAYS_DETAILED = True
    PLAIN_DETAILS = True

    REASON = (
        "the keystore path leads through a link that belongs to another user, or to "
        "something that is not a regular file; nothing was written"
    )

    def __init__(self, detail: Optional[str] = None) -> None:
        super().__init__(detail or self.REASON)


class KeystoreUnloadableError(KeystoreError):
    """A save was refused because the result could not be loaded again (gitlab#406)."""

    # shown without --debug as well: the escaped, shortened key-type names
    # and fixed wording; never another value of the keystore
    ALWAYS_DETAILED = True
    PLAIN_DETAILS = True

    REASON = (
        "the keystore was not saved: it would not pass the checks applied when a "
        "keystore is loaded; the file on disk is unchanged"
    )

    def __init__(self, key_types: Optional[List[str]] = None) -> None:
        if key_types:
            names = ", ".join(f"'{name}'" for name in key_types[:5])
            super().__init__(
                f"the keystore was not saved: key type {names} is not one the keystore "
                "format knows, so the keystore could not be loaded again; the file on "
                "disk is unchanged"
            )
        else:
            super().__init__(self.REASON)


class KeystoreBusyError(KeystoreError):
    """Another process kept the keystore lock for longer than the timeout."""

    REASON = "the keystore is in use by another process; nothing was written - try again"

    def __init__(self) -> None:
        super().__init__(self.REASON)


# A leftover temporary file of a save that died is removed by a later save
# once it is this old; a writer holds the lock for seconds.
STALE_KEYSTORE_TEMP_SECONDS = 600.0

_UNLOCKED_KEYSTORES_REPORTED: set = set()


def _warn_keystore_unlocked(lock_path: str, why: str) -> None:
    """Say once per lock file that keystore writes are not serialised here.

    Args:
        lock_path: The lock file that cannot be used.
        why: A fixed reason (no file content, no exception text).
    """
    if lock_path in _UNLOCKED_KEYSTORES_REPORTED:
        return
    _UNLOCKED_KEYSTORES_REPORTED.add(lock_path)
    eprint(
        f"Warning: the keystore lock file {sanitize_for_display(str(lock_path))} cannot be "
        f"used ({why}); continuing without it. Do not run two commands that change this "
        "keystore at the same time."
    )


#: Largest keystore a load accepts, in characters of decoded text: the limit
#: of the JSON validator (``SecureJSONValidator.MAX_JSON_SIZE``), which
#: refuses anything larger. At most twice as many bytes are read from a file.
MAX_KEYSTORE_FILE_SIZE = 1024 * 1024

#: Largest keystore file whose content is compared (a keystore takes a few
#: kilobytes per key). A larger file never equals a version this process saw.
_STATE_READ_LIMIT = 64 * 1024 * 1024


def _content_state(content: bytes) -> Tuple[Any, ...]:
    """Identity of one version of the keystore file: its size and SHA-256.

    The content, not a timestamp: file systems with coarse or frozen
    modification times (FAT, some network and overlay mounts) give two
    different versions written in the same tick the same time (gitlab#405).

    Args:
        content: The bytes of the file.

    Returns:
        A value equal for equal content only.
    """
    return (len(content), hashlib.sha256(content).hexdigest())


def _path_state(path: str, dir_fd: Optional[int] = None) -> Tuple[Any, ...]:
    """The :func:`_content_state` of the file that is at ``path`` now.

    Args:
        path: The file that a save replaces.
        dir_fd: Descriptor of the file's checked directory; the file is then
            opened by its name relative to it, without following a link.

    Returns:
        The state; for something that is not a regular file, or is larger
        than :data:`_STATE_READ_LIMIT`, a value no content state equals.

    Raises:
        OSError: The file is not there or cannot be read.
    """
    fd = os.open(
        path if dir_fd is None else os.path.basename(path),
        os.O_RDONLY
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | (0 if dir_fd is None else getattr(os, "O_NOFOLLOW", 0)),
        dir_fd=dir_fd,
    )
    try:
        regular = stat.S_ISREG(os.fstat(fd).st_mode)
    except BaseException:
        os.close(fd)
        raise
    if not regular:
        os.close(fd)
        return ("not a regular file",)
    with os.fdopen(fd, "rb") as handle:
        content = handle.read(_STATE_READ_LIMIT + 1)
    if len(content) > _STATE_READ_LIMIT:
        return ("larger than a keystore",)
    return _content_state(content)


def _acquire_keystore_file_lock(
    lock_path: str, timeout: float, dir_fd: Optional[int] = None
) -> Optional[int]:
    """Take the advisory lock file of a keystore.

    Args:
        lock_path: The sidecar lock file (``<keystore>.lock``).
        timeout: Seconds to wait for another holder.
        dir_fd: Descriptor of the keystore's checked directory; the lock file
            is then opened by its name relative to it.

    Returns:
        The locked descriptor, or ``None`` when no lock can be taken here at
        all (no ``fcntl``, a read-only directory, a file system without
        ``flock``, a lock path that is not a regular file or belongs to
        another user). Without a lock the caller proceeds as before, after a
        warning (once per lock file; none on a platform without ``fcntl``);
        lost updates are then still caught by the changed-on-disk check in
        :meth:`PQCKeystore.save_keystore`.

    Raises:
        KeystoreBusyError: another process held the lock for ``timeout``.
    """
    if fcntl is None:
        return None
    try:
        fd = os.open(
            lock_path if dir_fd is None else os.path.basename(lock_path),
            os.O_RDWR
            | os.O_CREAT
            | os.O_NONBLOCK
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0),
            0o600,
            dir_fd=dir_fd,
        )
    except OSError as error:
        logger.debug("keystore lock file unavailable (errno %s)", error.errno)
        _warn_keystore_unlocked(lock_path, "it cannot be opened or created")
        return None
    try:
        lock_stat = os.fstat(fd)
        if not stat.S_ISREG(lock_stat.st_mode):
            _warn_keystore_unlocked(lock_path, "it is not a regular file")
            os.close(fd)
            return None
        if hasattr(os, "geteuid") and lock_stat.st_uid != os.geteuid():
            # a file somebody else put there: they could hold the lock for
            # ever and stop every write to this keystore
            _warn_keystore_unlocked(lock_path, "it belongs to another user")
            os.close(fd)
            return None
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return fd
            except OSError as error:
                if error.errno not in (errno.EWOULDBLOCK, errno.EAGAIN, errno.EINTR):
                    # e.g. ENOLCK / EOPNOTSUPP: this file system cannot lock
                    logger.debug("keystore lock not supported here (errno %s)", error.errno)
                    _warn_keystore_unlocked(lock_path, "this file system has no file locks")
                    os.close(fd)
                    return None
                if time.monotonic() >= deadline:
                    logger.warning("Keystore lock: %s", KeystoreBusyError.REASON)
                    raise KeystoreBusyError() from None
            time.sleep(0.05 + secrets.randbelow(50) / 1000.0)
    except BaseException:
        # the descriptor is closed on every path that does not return it
        try:
            os.close(fd)
        except OSError:
            pass
        raise


# Keystore path as given -> [file that is written, holders, descriptor of
# its directory or None]. Set by the outermost keystore_write_lock so that
# everything inside one locked operation (lock file, changed-on-disk check,
# sweep, write) uses ONE resolution of a symbolic link, however often the
# link is re-pointed, and - where the platform allows - ONE open directory,
# so that nothing is looked up by name again after the check (gitlab#405).
_PINNED_WRITE_TARGETS: Dict[str, list] = {}


#: Most links followed from a keystore path before it counts as a loop.
_KEYSTORE_LINK_HOPS = 40
# Link targets whose directory was reported as not writable (one note each).
_UNWRITABLE_LINK_TARGETS_REPORTED: set = set()


def _keystore_link_is_trusted(link_path: str, found: os.stat_result) -> bool:
    """Whether a save may follow the symbolic link at ``link_path``.

    The link belongs to the user, or to root outside a directory everybody
    can write to. This is stricter than the kernel's ``fs.protected_symlinks``
    (which only looks at links in sticky world-writable directories, and
    there also accepts a link of the directory's owner): here somebody
    else's link is not followed wherever it is.

    Args:
        link_path: Path of the link (its directory already resolved).
        found: ``os.lstat`` of the link.

    Returns:
        True when the link may be followed.
    """
    if not hasattr(os, "geteuid"):
        return True
    if found.st_uid == os.geteuid():
        return True
    if found.st_uid == 0:
        try:
            parent = os.stat(os.path.dirname(link_path))
        except OSError:
            return False
        return not parent.st_mode & stat.S_IWOTH
    return False


#: Whether a keystore path through a linked directory that fails the
#: ownership rule is refused, for loading and for saving (the 1.5 line), or
#: only warned about (the 1.4 line: such paths worked with 1.4.9, e.g. in a
#: container where the system's links appear to belong to "nobody", and keep
#: working there).
REFUSE_UNTRUSTED_DIRECTORY_LINKS = False
# Linked directories already warned about (one warning each).
_UNTRUSTED_DIRECTORY_LINKS_REPORTED: set = set()


def _walk_directory(directory: str) -> Tuple[str, Optional[str]]:
    """Resolve a directory path one component at a time, checking every link.

    ``os.path.realpath`` follows whatever link it meets. Here each symbolic
    link on the way has to pass :func:`_keystore_link_is_trusted`, the rule
    that already applies to a link in the last place of a keystore path.

    Args:
        directory: A directory path (need not exist).

    Returns:
        ``(resolved, None)`` when every link on the way may be followed,
        else ``(resolved so far, link)`` with the first link that may not
        (it belongs to somebody else, cannot be read, or is part of a loop).
    """
    if not hasattr(os, "geteuid"):
        return os.path.realpath(directory), None
    start = directory if os.path.isabs(directory) else os.path.join(os.getcwd(), directory)
    pending = [part for part in start.split(os.sep) if part and part != "."]
    pending.reverse()
    resolved = os.sep
    hops = 0
    while pending:
        part = pending.pop()
        if part == "..":
            resolved = os.path.dirname(resolved)  # nothing below is a link any more
            continue
        candidate = os.path.join(resolved, part)
        try:
            found = os.lstat(candidate)
        except OSError:
            # not there (or not ours to look at): no link to follow; whatever
            # uses the path fails by itself
            resolved = candidate
            continue
        if not stat.S_ISLNK(found.st_mode):
            resolved = candidate
            continue
        hops += 1
        if hops > _KEYSTORE_LINK_HOPS or not _keystore_link_is_trusted(candidate, found):
            return resolved, candidate
        try:
            pointed = os.readlink(candidate)
        except OSError:
            return resolved, candidate
        if os.path.isabs(pointed):
            resolved = os.sep
        pending.extend(
            reversed([piece for piece in pointed.split(os.sep) if piece and piece != "."])
        )
    return resolved, None


# Decided once, at import: whether files can be opened, replaced and removed
# relative to a directory descriptor on this platform.
_DIR_FD_CAPABLE = (
    hasattr(os, "geteuid")
    and hasattr(os, "O_NOFOLLOW")
    and hasattr(os, "O_DIRECTORY")
    and {os.open, os.stat, os.readlink, os.unlink, os.rename} <= os.supports_dir_fd
    and os.listdir in os.supports_fd
)


def _dir_fd_capable() -> bool:
    """Whether files can be opened, replaced and removed relative to a directory descriptor."""
    return _DIR_FD_CAPABLE


def _open_resolved_directory(directory: str) -> Optional[int]:
    """Open a directory that :func:`_walk_directory` resolved, following no link.

    The resolved path holds no symbolic link, so every component is opened
    with ``O_NOFOLLOW`` relative to the one before. What is then created,
    replaced, locked or read relative to the returned descriptor is in the
    directory that was checked, whatever happens to the names afterwards
    (gitlab#405: no second look-up by name between the check and the use).

    Directories on the way are only passed through (``O_PATH`` where the
    system has it), so one that can be entered but not listed - a home
    directory with mode 0711 - is no obstacle. The last directory is opened
    for reading when that is allowed (it is then listed and synced as well),
    else also only for passing through.

    Args:
        directory: An absolute path without links, as resolved just before.

    Returns:
        A directory descriptor the caller closes; ``None`` where descriptors
        cannot be used like that (Windows), or the directory is missing or
        cannot be entered - the caller then works by name, as before, and
        that operation reports what is wrong.

    Raises:
        KeystorePathError: On the 1.5 line, when a component has become a
            symbolic link since it was resolved.
    """
    if not _dir_fd_capable() or not os.path.isabs(directory):
        return None
    base = os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0)
    reading = base | os.O_RDONLY
    passing = base | getattr(os, "O_PATH", os.O_RDONLY)
    parts = [part for part in directory.split(os.sep) if part and part != "."]
    try:
        fd = os.open(os.sep, passing if parts else reading)
    except OSError:
        return None
    try:
        for index, part in enumerate(parts):
            attempts = (
                [passing] if index < len(parts) - 1 or reading == passing else [reading, passing]
            )
            following = None
            for flags in attempts:
                try:
                    following = os.open(part, flags | os.O_NOFOLLOW, dir_fd=fd)
                    break
                except PermissionError:
                    continue  # may be entered but not listed
                except OSError:
                    break
            if following is None:
                became_a_link = part == ".."
                if not became_a_link:
                    try:
                        became_a_link = stat.S_ISLNK(
                            os.stat(part, dir_fd=fd, follow_symlinks=False).st_mode
                        )
                    except OSError:
                        became_a_link = False
                if became_a_link and REFUSE_UNTRUSTED_DIRECTORY_LINKS:
                    raise KeystorePathError(
                        "the keystore path changed while it was checked (a directory on "
                        "the way was replaced by a link); nothing was read or written"
                    ) from None
                return None
            try:
                os.close(fd)
            finally:
                fd = following  # closed below if the close above failed
        opened, fd = fd, -1
        return opened
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _keystore_read_refused(text: str) -> None:
    """Refuse a load on the 1.5 line; on the 1.4 line return (the file is read by name)."""
    if REFUSE_UNTRUSTED_DIRECTORY_LINKS:
        raise KeystorePathError(text)


def _not_regular_for_read(given: str) -> str:
    return (
        f"the keystore path '{sanitize_for_display(str(given))}' leads to something that is "
        "not a regular file; the keystore was not read"
    )


def _open_keystore_by_descriptor(given: str) -> Optional[int]:
    """Open a keystore file for reading the way a save resolves it (gitlab#405).

    The whole chain is walked: linked directories, a link in the last place,
    and the directories and links of whatever that link points to. Every link
    has to pass :func:`_keystore_link_is_trusted`. The file is opened
    relative to the descriptor of its checked directory, without following a
    link and without blocking, and has to be a regular file.

    Args:
        given: The keystore path as the caller has it.

    Returns:
        A descriptor of the regular file, or ``None`` when the file is to be
        opened by name: descriptors cannot be used here or the directory
        cannot be entered, or - on the 1.4 line only, where the file is then
        read as 1.4.9 read it - a link belongs to somebody else, the path is
        not a regular file, or a step failed for another reason than a link
        that appeared.

    Raises:
        KeystorePathError: A name that was looked at turned into a link
            before it was opened (both lines). On the 1.5 line also: a link
            on the way belongs to somebody else, the links form a loop, or
            the path does not lead to a regular file.
        OSError: On the 1.5 line, whatever a step of the walk failed with
            (the file is not opened by name instead).
    """
    if not _dir_fd_capable():
        return None
    directory, foreign = _walk_directory(os.path.dirname(given) or ".")
    name = os.path.basename(given)
    for _hop in range(_KEYSTORE_LINK_HOPS + 1):
        if foreign is not None:
            _keystore_read_refused(_untrusted_link_text(foreign, "the keystore was not read"))
            _warn_untrusted_directory_link(foreign)
            return None
        if name in ("", ".", ".."):
            _keystore_read_refused(_not_regular_for_read(given))
            return None
        directory_fd = _open_resolved_directory(directory)
        if directory_fd is None:
            return None
        try:
            try:
                found = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            except OSError:
                if REFUSE_UNTRUSTED_DIRECTORY_LINKS:
                    raise
                return None
            if stat.S_ISLNK(found.st_mode):
                link_path = os.path.join(directory, name)
                if not _keystore_link_is_trusted(link_path, found):
                    foreign = link_path
                    continue
                try:
                    pointed = os.readlink(name, dir_fd=directory_fd)
                except OSError:
                    if REFUSE_UNTRUSTED_DIRECTORY_LINKS:
                        raise
                    return None
                pointed = os.path.join(directory, pointed)
                directory, foreign = _walk_directory(os.path.dirname(pointed) or ".")
                name = os.path.basename(pointed)
                continue
            try:
                fd = os.open(
                    name,
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0),
                    dir_fd=directory_fd,
                )
            except OSError as error:
                if error.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
                    # it was no link a moment ago: never follow it by name now
                    raise KeystorePathError(
                        "the keystore path changed while it was checked (the file was "
                        "replaced by a link); the keystore was not read"
                    ) from None
                if REFUSE_UNTRUSTED_DIRECTORY_LINKS:
                    raise
                return None
            try:
                regular = stat.S_ISREG(os.fstat(fd).st_mode)
            except BaseException:
                os.close(fd)
                raise
            if not regular:
                os.close(fd)
                _keystore_read_refused(_not_regular_for_read(given))
                return None
            return fd
        finally:
            os.close(directory_fd)
    _keystore_read_refused(_untrusted_link_text(given, "the keystore was not read"))
    _warn_untrusted_directory_link(given)
    return None


def _open_keystore_by_name_checked(given: str) -> int:
    """Open a keystore by name on the 1.5 line, with the checks of the last place.

    Used only where the directory could not be opened by descriptor. The
    linked directories were already checked by :func:`_walk_directory`; here
    a link in the last place has to pass the ownership rule, and the file is
    opened without blocking and has to be a regular file.

    Args:
        given: The keystore path as the caller has it.

    Returns:
        A descriptor of the regular file.

    Raises:
        KeystorePathError: A foreign link in the last place, or no regular file.
        OSError: The file cannot be opened.
    """
    found = os.lstat(given)
    if stat.S_ISLNK(found.st_mode):
        link_path = os.path.join(
            os.path.realpath(os.path.dirname(given) or "."), os.path.basename(given)
        )
        if not _keystore_link_is_trusted(link_path, found):
            raise KeystorePathError(_untrusted_link_text(link_path, "the keystore was not read"))
    fd = os.open(given, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
    try:
        regular = stat.S_ISREG(os.fstat(fd).st_mode)
    except BaseException:
        os.close(fd)
        raise
    if not regular:
        os.close(fd)
        raise KeystorePathError(_not_regular_for_read(given))
    return fd


# Whether the note about a keystore that is opened by name was printed.
_BY_NAME_LOADS_REPORTED: set = set()


def _open_keystore_for_read(keystore_path: Any):
    """Open the keystore file as text, by descriptor walk where that is possible.

    Args:
        keystore_path: The keystore path as the caller has it (``str``,
            ``bytes`` or path object).

    Returns:
        A text-mode file object (its ``buffer`` gives the bytes).

    Raises:
        KeystorePathError: See :func:`_open_keystore_by_descriptor`.
        OSError: The file cannot be opened.
    """
    given = os.fsdecode(keystore_path)
    fd = _open_keystore_by_descriptor(given)
    if fd is None:
        if _dir_fd_capable() and not _BY_NAME_LOADS_REPORTED:
            _BY_NAME_LOADS_REPORTED.add(True)
            eprint(
                "Note: a keystore file is opened by name here, not relative to its "
                "checked directory (the directory cannot be opened that way, or the "
                "path is read as release 1.4.9 read it)."
            )
        if not (REFUSE_UNTRUSTED_DIRECTORY_LINKS and hasattr(os, "geteuid")):
            return open(given, "r")
        fd = _open_keystore_by_name_checked(given)
    try:
        return open(fd, "r")
    except BaseException:
        os.close(fd)
        raise


def _loaded_file_state(keystore_path: Any) -> Tuple[Any, ...]:
    """The :func:`_content_state` of the file a load of this keystore reads now."""
    with _open_keystore_for_read(keystore_path) as handle:
        return _content_state(handle.buffer.read(2 * MAX_KEYSTORE_FILE_SIZE + 1))


def _untrusted_link_text(link: str, consequence: str) -> str:
    """Message for a linked directory that fails the ownership rule."""
    return (
        f"the keystore path leads through the link '{sanitize_for_display(str(link))}', "
        "which belongs to another user (or is part of a loop of links); "
        f"{consequence}. Name the keystore by its real path."
    )


def _warn_untrusted_directory_link(link: str) -> None:
    """Say once per link that a keystore path crosses somebody else's link."""
    if link in _UNTRUSTED_DIRECTORY_LINKS_REPORTED:
        return
    _UNTRUSTED_DIRECTORY_LINKS_REPORTED.add(link)
    eprint(
        "Warning: "
        + _untrusted_link_text(
            link, "it is used as before on this release line; the 1.5 line refuses such a path"
        )
    )


def _not_a_regular_file(path: str) -> "KeystorePathError":
    return KeystorePathError(
        f"the keystore path '{sanitize_for_display(str(path))}' leads to something that is "
        "not a regular file; nothing was written"
    )


def _resolve_keystore_write_target(given: str) -> str:
    """Decide which file a save of the keystore at ``given`` replaces.

    A keystore path that is a symbolic link the user set up is written at the
    link's target and the link stays. In every other case the link itself is
    replaced by the new regular file, which is what releases up to 1.4.9 did
    with any link (so nothing that could be updated there stops working):

    * the link, or a link it leads to, dangles or loops: writing through it
      would create the keystore, its temporary file and its lock wherever
      the link points, which may be a place somebody else chose;
    * any link on the way belongs to another user (root excepted, outside a
      directory everybody can write to). The chain is walked one link at a
      time so that the rule holds for every hop, not only for the first;
    * the directory of the final target cannot be written by this user: a
      save there would fail, where 1.4.9 replaced the link and succeeded.

    Directories are resolved one component at a time (gitlab#405): a linked
    directory somebody else controls on the way to the keystore itself is
    refused on the 1.5 line, since there is no place left to write that this
    user chose (the 1.4 line warns and writes where 1.4.9 wrote); on the way
    to a link's target it makes the save replace the link.

    Args:
        given: The keystore path as the caller has it.

    Returns:
        The path to lock, check and replace.

    Raises:
        KeystorePathError: A linked directory on the way to ``given`` fails
            the ownership rule (1.5 line), or the path leads to something
            that is not a regular file (a directory, a device).
    """
    directory, foreign = _walk_directory(os.path.dirname(given) or ".")
    if foreign is not None:
        if REFUSE_UNTRUSTED_DIRECTORY_LINKS:
            raise KeystorePathError(_untrusted_link_text(foreign, "nothing was written"))
        _warn_untrusted_directory_link(foreign)
        directory = os.path.realpath(os.path.dirname(given) or ".")  # as 1.4.9 did
    name = os.path.basename(given)
    if name in ("", ".", ".."):
        beside_the_link = os.path.realpath(given)  # names a directory
    else:
        beside_the_link = os.path.join(directory, name)
    try:
        found = os.lstat(beside_the_link)
    except OSError:
        return beside_the_link
    if not stat.S_ISLNK(found.st_mode):
        if not stat.S_ISREG(found.st_mode):
            raise _not_a_regular_file(given)
        return beside_the_link
    current = beside_the_link
    for _hop in range(_KEYSTORE_LINK_HOPS):
        try:
            found = os.lstat(current)
        except OSError:
            return beside_the_link  # dangling
        if not stat.S_ISLNK(found.st_mode):
            break
        if not _keystore_link_is_trusted(current, found):
            return beside_the_link
        try:
            pointed = os.readlink(current)
        except OSError:
            return beside_the_link
        pointed = os.path.join(os.path.dirname(current), pointed)
        directory, foreign = _walk_directory(os.path.dirname(pointed) or ".")
        if foreign is not None or not os.path.isdir(directory):
            return beside_the_link
        name = os.path.basename(pointed)
        if name in ("", ".", ".."):
            return beside_the_link  # a link to a directory is not a keystore
        current = os.path.join(directory, name)
    else:
        return beside_the_link  # too many links: a loop
    if not stat.S_ISREG(found.st_mode):
        raise _not_a_regular_file(given)  # e.g. a link to a directory
    if not os.access(os.path.dirname(current), os.W_OK):
        if current not in _UNWRITABLE_LINK_TARGETS_REPORTED:
            _UNWRITABLE_LINK_TARGETS_REPORTED.add(current)
            eprint(
                f"Note: the keystore link '{sanitize_for_display(str(given))}' points into a "
                "directory that cannot be written; a save replaces the link itself."
            )
        return beside_the_link
    return current


def keystore_write_target(keystore_path: str) -> str:
    """The file a save of this keystore replaces (see :func:`_resolve_keystore_write_target`).

    Inside :func:`keystore_write_lock` this is the resolution the lock was
    taken on; outside it is resolved now.

    Args:
        keystore_path: The keystore path as the caller has it.

    Returns:
        The path that is locked, checked and replaced.
    """
    return _write_target_and_directory(keystore_path)[0]


def _write_target_and_directory(keystore_path: Any) -> Tuple[str, Optional[int]]:
    """The write target and, inside a locked operation, its directory descriptor.

    Args:
        keystore_path: The keystore path as the caller has it.

    Returns:
        ``(target, dir_fd)``. ``dir_fd`` belongs to the locked operation (do
        not close it) and is ``None`` outside one, and where no descriptor
        could be opened; files are then addressed by name.
    """
    given = os.fsdecode(keystore_path)
    with _PROCESS_LOCKS_GUARD:
        pinned = _PINNED_WRITE_TARGETS.get(given)
        if pinned is not None:
            return pinned[0], pinned[2]
    return _resolve_keystore_write_target(given), None


@contextlib.contextmanager
def _pinned_write_target(keystore_path: Any) -> Iterator[list]:
    """Resolve the write target once and keep it for everything nested inside.

    Yields:
        ``[target, holders, dir_fd]`` (see :data:`_PINNED_WRITE_TARGETS`).
    """
    given = os.fsdecode(keystore_path)
    with _PROCESS_LOCKS_GUARD:
        pinned = _PINNED_WRITE_TARGETS.get(given)
        if pinned is None:
            target = _resolve_keystore_write_target(given)
            pinned = [target, 0, _open_resolved_directory(os.path.dirname(target))]
            _PINNED_WRITE_TARGETS[given] = pinned
        pinned[1] += 1
    try:
        yield pinned
    finally:
        with _PROCESS_LOCKS_GUARD:
            pinned[1] -= 1
            if pinned[1] == 0:
                if _PINNED_WRITE_TARGETS.get(given) is pinned:
                    del _PINNED_WRITE_TARGETS[given]
                directory_fd, pinned[2] = pinned[2], None
                if directory_fd is not None:
                    try:
                        os.close(directory_fd)
                    except OSError:
                        pass


@contextlib.contextmanager
def keystore_write_lock(keystore_path: str, timeout: Optional[float] = None) -> Iterator[bool]:
    """Serialise writers of one keystore file (see :func:`_keystore_write_lock_on`).

    The path is resolved once here; saves inside the section write to that
    same resolution, relative to the directory that was opened here.
    """
    with _pinned_write_target(keystore_path) as pinned:
        with _keystore_write_lock_on(pinned[0], timeout, pinned[2]) as locked:
            yield locked


@contextlib.contextmanager
def _keystore_write_lock_on(
    key: str, timeout: Optional[float] = None, dir_fd: Optional[int] = None
) -> Iterator[bool]:
    """Serialise writers of one keystore file across threads and processes.

    Hold it across a whole read-modify-write (load, change, save): two
    encryptions that each add a key would otherwise both start from the same
    file and the later ``os.replace`` would drop the other one's key, leaving
    its file undecryptable (gitlab#382). Re-entrant within a thread, so
    :meth:`PQCKeystore.save_keystore` can take it again inside a caller's
    section. Readers do not need it: the file is only ever replaced whole.

    Args:
        key: The file that is written (already resolved). The lock is the
            sidecar file ``<key>.lock`` (kept, never unlinked: removing it
            would let a waiter lock a file nobody else looks at any more).
        timeout: Seconds to wait for another process
            (default :data:`KEYSTORE_LOCK_TIMEOUT`).
        dir_fd: Descriptor of the directory of ``key``, when the caller has
            one; the lock file is then opened relative to it.

    Yields:
        ``True`` when the cross-process lock is held, ``False`` when it is not
        available on this system and only the in-process lock applies.

    Raises:
        KeystoreBusyError: another process held the lock for ``timeout``.
    """
    with _PROCESS_LOCKS_GUARD:
        entry = _PROCESS_LOCKS.setdefault(key, {"rlock": threading.RLock(), "fd": None, "depth": 0})
    entry["rlock"].acquire()
    try:
        if entry["depth"] == 0:
            entry["fd"] = _acquire_keystore_file_lock(
                key + ".lock", KEYSTORE_LOCK_TIMEOUT if timeout is None else timeout, dir_fd
            )
        entry["depth"] += 1
        try:
            yield entry["fd"] is not None
        finally:
            entry["depth"] -= 1
            if entry["depth"] == 0 and entry["fd"] is not None:
                fd, entry["fd"] = entry["fd"], None
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
                finally:
                    os.close(fd)
    finally:
        entry["rlock"].release()


# Import portable media modules
try:
    from .portable_media import (
        QRKeyDistribution,
        QRKeyError,
        QRKeyFormat,
        USBCreationError,
        USBDriveCreator,
        USBSecurityProfile,
        create_portable_usb,
        verify_usb_integrity,
    )

    QR_AVAILABLE = True
    USB_AVAILABLE = True
except ImportError:
    QR_AVAILABLE = False
    USB_AVAILABLE = False


class KeystoreSecurityLevel(Enum):
    """Security levels for keystores"""

    STANDARD = "standard"
    HIGH = "high"
    PARANOID = "paranoid"


class PQCKeystore:
    """
    Post-Quantum Cryptography Keystore

    This class manages storage and retrieval of PQC keypairs.
    """

    # Keystore format version
    # v2 (H4): the whole keystore structure is authenticated with an
    # HMAC-SHA256 over canonical JSON, keyed by a subkey derived from the
    # master key. v1 (unauthenticated) keystores are still readable and are
    # auto-upgraded on load.
    KEYSTORE_VERSION = 2
    SUPPORTED_KEYSTORE_VERSIONS = (1, 2)

    # Domain-separation label for the integrity subkey: the master key is
    # used directly as the AES-GCM key for private keys, so the MAC key must
    # be derived, never the master key itself.
    INTEGRITY_KEY_LABEL = b"openssl_encrypt.keystore.integrity.v2"
    INTEGRITY_ALG = "HMAC-SHA256"

    # Encryption parameters for different security levels
    SECURITY_PARAMS = {
        KeystoreSecurityLevel.STANDARD: {
            "pbkdf2_iterations": 100000,
            "argon2_time_cost": 3,
            "argon2_memory_cost": 65536,
            "argon2_parallelism": 4,
        },
        KeystoreSecurityLevel.HIGH: {
            "pbkdf2_iterations": 500000,
            "argon2_time_cost": 6,
            "argon2_memory_cost": 262144,
            "argon2_parallelism": 8,
        },
        KeystoreSecurityLevel.PARANOID: {
            "pbkdf2_iterations": 1000000,
            "argon2_time_cost": 8,
            "argon2_memory_cost": 1048576,
            "argon2_parallelism": 8,
        },
    }

    def __init__(self, keystore_path: str):
        """
        Initialize a keystore object

        Args:
            keystore_path: Path to the keystore file
        """
        self.keystore_path = keystore_path
        self.keystore_data = None
        self.master_key = None
        self._key_cache = {}
        # gitlab#382: which version of the file this object's data came from
        # (_STATE_UNKNOWN: not tracked, None: no file expected yet), and the
        # version a running save is about to put in place.
        self._disk_state = _STATE_UNKNOWN
        self._replacing_state = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
        return False

    def close(self):
        """Securely clear master key and cached private keys from memory."""
        self._wipe_master_key()
        self.clear_cache()

    def _wipe_master_key(self) -> None:
        """Zero the master key buffer in place and drop it (gitlab#329).

        _derive_key returns a bytearray, so this is a real in-place wipe; the
        former wipe of a throwaway bytearray copy left the real key intact.
        """
        if self.master_key is not None:
            secure_memzero(self.master_key)
            self.master_key = None

    def _wipe_cached_key(self, key_id: str) -> None:
        """Zero one cached private key in place and evict it (gitlab#329)."""
        entry = self._key_cache.pop(key_id, None)
        if entry is not None:
            secure_memzero(entry[1])

    def __del__(self):
        self.close()

    def create_keystore(
        self,
        password: str,
        security_level: KeystoreSecurityLevel = KeystoreSecurityLevel.STANDARD,
    ) -> None:
        """
        Create a new keystore with the given password

        Args:
            password: Master password for the keystore
            security_level: Security level for encryption parameters

        Raises:
            KeystoreError: If the keystore already exists
        """
        if os.path.exists(self.keystore_path):
            raise KeystoreError(f"Keystore already exists at {self.keystore_path}")

        # Generate a random salt for key derivation
        salt = os.urandom(16)

        # Create keystore structure
        self.keystore_data = {
            "version": self.KEYSTORE_VERSION,
            "created": datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z",
            "last_modified": datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z",
            "security_level": security_level.value,
            "encryption": {
                "salt": base64.b64encode(salt).decode("utf-8"),
                **self.SECURITY_PARAMS[security_level],
            },
            "keys": {},
        }

        # Derive master key
        self.master_key = self._derive_master_key(password, salt, security_level)

        # Save the keystore; a file that appeared meanwhile is not overwritten
        self._disk_state = None
        self.save_keystore()

    def load_keystore(self, password: str, allow_legacy: bool = False) -> None:
        """
        Load an existing keystore

        Args:
            password: Master password for the keystore
            allow_legacy: If True, permit loading an unauthenticated (legacy v1
                or downgraded) keystore and upgrade it to the authenticated v2
                format. Off by default so a plain load fails closed on any file
                without a valid integrity MAC. Intended for the explicit
                ``keystore migrate`` opt-in (see :meth:`migrate_legacy_keystore`).

        Raises:
            FileNotFoundError: If the keystore file doesn't exist
            KeystoreError: If the keystore format is invalid
            KeystoreIntegrityError: If the keystore is unauthenticated and
                ``allow_legacy`` is False, or if a v2 keystore fails its MAC
            KeystorePasswordError: If the password is incorrect
        """
        if not os.path.exists(self.keystore_path):
            raise FileNotFoundError(f"Keystore not found at {self.keystore_path}")

        _warn_if_keystore_is_exposed(self.keystore_path)

        # Load keystore file. The path is walked link by link and the file is
        # opened relative to its checked directory (gitlab#405).
        try:
            with _open_keystore_for_read(self.keystore_path) as f:
                # MED-8 Security fix: Use secure JSON validation for keystore loading
                # gitlab#382: remember which version was read, so a save can
                # tell that somebody else replaced the file in the meantime.
                # The bytes are read once; the text is decoded from those
                # same bytes, exactly as the text-mode file would (gitlab#405).
                raw = None
                try:
                    # bounded: a load refuses more than MAX_KEYSTORE_FILE_SIZE
                    # characters of DECODED text (the validator's limit, as
                    # in 1.4.9). The bytes may be more than that - a file
                    # with CRLF line ends - so twice the limit is read and
                    # the decision stays with the validator.
                    raw = f.buffer.read(2 * MAX_KEYSTORE_FILE_SIZE + 1)
                except (AttributeError, TypeError, ValueError):
                    raw = None  # not a real file object (a stand-in in a test)
                if isinstance(raw, bytes) and len(raw) > 2 * MAX_KEYSTORE_FILE_SIZE:
                    raise KeystoreCorruptedError(
                        f"Keystore file is too large (more than {MAX_KEYSTORE_FILE_SIZE} characters)"
                    )
                if isinstance(raw, bytes):
                    json_content = io.TextIOWrapper(
                        io.BytesIO(raw), encoding=f.encoding, errors=f.errors
                    ).read()
                    self._disk_state = _content_state(raw)
                else:
                    json_content = f.read()
                    self._disk_state = _STATE_UNKNOWN
                try:
                    from .json_validator import (
                        JSONSecurityError,
                        JSONValidationError,
                        secure_keystore_loads,
                    )

                    self.keystore_data = secure_keystore_loads(json_content)
                except (JSONSecurityError, JSONValidationError) as e:
                    raise KeystoreCorruptedError(f"Keystore file validation failed: {e}")
                except ImportError:
                    # Fallback to basic JSON loading if validator not available
                    try:
                        self.keystore_data = json.loads(json_content)
                    except json.JSONDecodeError as e:
                        raise KeystoreCorruptedError(
                            f"Keystore file is corrupted or invalid JSON: {sanitize_for_display(str(e))}"
                        )
        except json.JSONDecodeError:
            raise KeystoreCorruptedError("Keystore file is corrupted or invalid JSON")

        # Validate version
        if (
            "version" not in self.keystore_data
            or self.keystore_data["version"] not in self.SUPPORTED_KEYSTORE_VERSIONS
        ):
            raise KeystoreVersionError("Unsupported keystore version")
        version = self.keystore_data["version"]

        # Get encryption parameters
        if "encryption" not in self.keystore_data:
            raise KeystoreCorruptedError("Keystore missing encryption parameters")

        encryption = self.keystore_data["encryption"]
        if "salt" not in encryption:
            raise KeystoreCorruptedError("Keystore missing salt")

        # Get salt
        salt = base64.b64decode(encryption["salt"])

        # Determine security level
        security_level = KeystoreSecurityLevel(self.keystore_data.get("security_level", "standard"))

        # KEYSTORE-DOWNGRADE: the decision to authenticate must NOT be derived
        # from the attacker-controlled `version` field. Authenticate whenever an
        # integrity MAC is present, regardless of the declared version, so a
        # downgrade that keeps `integrity` but claims v1 cannot skip the check.
        integrity = self.keystore_data.get("integrity")
        integrity_present = isinstance(integrity, dict)

        if not integrity_present and not allow_legacy:
            # No integrity MAC: either a genuine legacy v1 keystore OR a
            # maliciously downgraded v2 file (integrity stripped, version forced
            # to 1). The two are indistinguishable by content, so fail closed -
            # loading either would risk trusting attacker-substituted plaintext
            # fields (e.g. public_key). The operator can opt in to an explicit,
            # loudly-warned upgrade via `keystore migrate` (allow_legacy=True).
            # Refuse before the master key is even derived: no password oracle,
            # no KDF cost on an attacker-supplied file, and no password-derived
            # key material exists for a file we refuse to trust.
            self.keystore_data = None
            # The raised exception's detail is scrubbed in production (secure
            # error handling), so surface the actionable guidance via a warning
            # too - Python routes WARNING to stderr by default.
            logger.warning(
                "Keystore %s has no integrity protection (legacy v1 format or a "
                "downgraded v2 file) and cannot be authenticated - refusing to "
                "load. If you trust the file's origin, run 'keystore migrate' to "
                "upgrade it to the authenticated v2 format after confirming it "
                "has not been tampered with.",
                self.keystore_path,
            )
            raise KeystoreIntegrityError(
                f"Keystore '{self.keystore_path}' has no integrity protection "
                "(legacy v1 format or a downgraded v2 file) and cannot be "
                "authenticated - refusing to load. If you trust the file's "
                "origin, run 'keystore migrate' to upgrade it to the "
                "authenticated v2 format after confirming it has not been "
                "tampered with."
            )

        # Derive master key - only for a file that is either MAC-protected or
        # explicitly opted into the legacy migration path.
        self.master_key = self._derive_master_key(password, salt, security_level)

        if integrity_present:
            # A wrong password is disambiguated from tampering inside
            # _verify_integrity (via the test_key).
            self._verify_integrity()

        # Verify password by checking a test key. For an authenticated store
        # this re-confirms after a valid MAC; on the allow_legacy upgrade path
        # it is the password verification before the store is re-sealed.
        if "test_key" in self.keystore_data:
            test_encrypted = base64.b64decode(self.keystore_data["test_key"])
            try:
                self._decrypt_data(test_encrypted)
            except Exception:
                # Clear master key and raise error
                self._wipe_master_key()
                self.keystore_data = None
                raise KeystorePasswordError("Incorrect keystore password")

        if not integrity_present:
            # Reached only with allow_legacy=True (explicit `keystore migrate`).
            # Upgrade to the authenticated v2 format, warning that the
            # pre-upgrade file's authenticity could not be verified.
            logger.warning(
                "Upgrading unauthenticated keystore %s to the authenticated v2 "
                "format. The authenticity of the pre-upgrade file could NOT be "
                "verified - only proceed if you trust its origin.",
                self.keystore_path,
            )
            if "test_key" not in self.keystore_data:
                logger.warning(
                    "Keystore %s has no test_key to verify the password - the "
                    "upgraded store is sealed under the supplied password; "
                    "verify the keys decrypt correctly afterwards.",
                    self.keystore_path,
                )
            self.save_keystore()

        # Reset key cache (wiping the previous entries in place - gitlab#329)
        self.clear_cache()

    def migrate_legacy_keystore(self, password: str) -> bool:
        """Explicitly upgrade a legacy/unauthenticated keystore to v2.

        A plain :meth:`load_keystore` refuses an unauthenticated (v1 or
        downgraded) keystore because it cannot be cryptographically
        distinguished from a tampered file. This method performs the opt-in
        upgrade: the caller asserts the file's provenance out-of-band. An
        already-authenticated v2 keystore is loaded and left valid (idempotent).

        Args:
            password: The master password.

        Returns:
            True once the keystore is loaded and stored in the authenticated
            v2 format.

        Raises:
            KeystorePasswordError: If the password is incorrect.
            KeystoreError: If the keystore cannot be loaded or saved.
        """
        self.load_keystore(password, allow_legacy=True)
        # load_keystore already re-seals an unauthenticated file as v2; ensure
        # an already-v2 store is written back in the current format too.
        if self.keystore_data.get("version") != self.KEYSTORE_VERSION:
            self.save_keystore()
        return True

    def _refuse_if_changed_on_disk(self) -> None:
        """Refuse a save that would silently drop somebody else's change.

        Raises:
            KeystoreChangedError: the file is not the version this object
                loaded (another writer replaced it), or a file exists where
                this object is creating a new keystore.
        """
        expected = self._disk_state
        if expected is _STATE_UNKNOWN:
            return
        target, directory_fd = _write_target_and_directory(self.keystore_path)
        try:
            current = _path_state(target, directory_fd)
        except FileNotFoundError:
            return  # nothing there to lose
        except OSError as error:
            if directory_fd is None or error.errno not in (
                errno.ELOOP,
                getattr(errno, "EMLINK", errno.ELOOP),
            ):
                return
            # The target is a symbolic link that this save replaces by a
            # regular file. What must not be lost is the file a load reads
            # through that link - the one this object was loaded from.
            try:
                current = _loaded_file_state(self.keystore_path)
            except FileNotFoundError:
                return  # a dangling link: nothing there to lose
            except (OSError, KeystoreError):
                if expected is None:
                    return  # creating: nothing behind the link that could be read
                current = None  # was read at load time, cannot be read now
        if current != expected:
            logger.warning("Keystore %s: %s", self.keystore_path, KeystoreChangedError.REASON)
            raise KeystoreChangedError()

    def _save_was_committed(self) -> bool:
        """Whether the last save put its file in place, judged from the disk.

        Used where an asynchronous exception may arrive between the replace
        and the statement that records its success (gitlab#381).
        """
        pending = self._replacing_state
        if pending is None:
            return False
        try:
            return _path_state(*_write_target_and_directory(self.keystore_path)) == pending
        except OSError:
            return False

    def save_keystore(self) -> None:
        """
        Save the keystore to disk

        The file is written to a new, uniquely named 0600 temporary file in
        the same directory and moved into place in one step, under the
        keystore lock; a failed save leaves no temporary file behind. A save
        over a file that another writer replaced since this object loaded it
        is refused instead of dropping that writer's keys (gitlab#382).

        Raises:
            KeystoreError: If the keystore hasn't been loaded or created
            KeystoreChangedError: If the file changed on disk since the load
            KeystoreBusyError: If another process keeps the keystore locked
        """
        if not self.keystore_data:
            raise KeystoreError("No keystore data to save")

        # H4: the integrity MAC is keyed from the master key, so an
        # unauthenticated save is no longer possible
        if not self.master_key:
            raise KeystoreError("Master key not available - cannot compute keystore integrity MAC")

        with keystore_write_lock(self.keystore_path) as locked:
            self._refuse_if_changed_on_disk()
            self._write_keystore_file()
            if locked:
                self._remove_stale_temp_files()

    def _remove_stale_temp_files(self) -> None:
        """Remove what a save that died left next to the keystore.

        Called with the keystore lock held. A temporary file holds a whole
        sealed keystore, after a password change possibly one under the old
        password. Only this user's regular, singly linked files with the
        temporary-file names of this keystore are removed (the fixed
        ``<keystore>.tmp`` of releases up to 1.4.9 included), and only when
        they are older than :data:`STALE_KEYSTORE_TEMP_SECONDS`, so a file a
        writer without the lock is using right now is left alone.
        """
        if not hasattr(os, "geteuid"):
            return
        target, directory_fd = _write_target_and_directory(self.keystore_path)
        directory, name = os.path.split(target)
        prefix, suffix = f".{name}.", ".tmp"

        def beside(entry: str) -> str:
            # by name relative to the checked directory, else by path
            return entry if directory_fd is not None else os.path.join(directory, entry)

        candidates = [beside(name + ".tmp")]
        try:
            for entry in os.listdir(directory_fd if directory_fd is not None else directory or "."):
                middle = entry[len(prefix) : -len(suffix)]
                if (
                    entry.startswith(prefix)
                    and entry.endswith(suffix)
                    and len(middle) == 16
                    and all(char in "0123456789abcdef" for char in middle)
                ):
                    candidates.append(beside(entry))
        except OSError:
            return
        now = time.time()
        for path in candidates:
            try:
                found = os.stat(path, dir_fd=directory_fd, follow_symlinks=False)
                if (
                    stat.S_ISREG(found.st_mode)
                    and found.st_uid == os.geteuid()
                    and found.st_nlink == 1
                    and now - found.st_mtime > STALE_KEYSTORE_TEMP_SECONDS
                ):
                    os.unlink(path, dir_fd=directory_fd)
            except OSError:
                continue

    def _refuse_unloadable_keystore(self, payload: bytes) -> None:
        """Refuse to write a keystore that :meth:`load_keystore` would not accept.

        The file about to be written is put through the check a load applies
        (size and structure limits, the keystore schema). A key type the
        schema does not list used to be saved all the same, and from then on
        no command could open the keystore, with every key in it (gitlab#406).

        Args:
            payload: The serialised keystore.

        Raises:
            KeystoreUnloadableError: The keystore would not load; nothing was
                written and the file on disk is unchanged.
        """
        try:
            from .json_validator import (
                JSONSecurityError,
                JSONValidationError,
                get_json_validator,
                secure_keystore_loads,
            )
        except ImportError:
            return  # a load falls back to plain JSON in that case, too
        try:
            secure_keystore_loads(payload.decode("ascii"))
            return
        except (JSONSecurityError, JSONValidationError):
            # never the validator's text: it can quote values of the keystore
            pass
        known: Optional[set] = None
        try:
            entries = get_json_validator().schemas["keystore"]["properties"]["keys"]
            for entry in entries["patternProperties"].values():
                known = set(entry["properties"]["algorithm"]["enum"])
        except (AttributeError, KeyError, TypeError):
            known = None
        unknown = []
        if known is not None:
            keys = self.keystore_data.get("keys", {})
            for key_data in keys.values() if isinstance(keys, dict) else ():
                algorithm = key_data.get("algorithm") if isinstance(key_data, dict) else None
                if algorithm is not None and (
                    not isinstance(algorithm, str) or algorithm not in known
                ):
                    unknown.append(sanitize_for_display(str(algorithm)[:60]))
        raise KeystoreUnloadableError(sorted(set(unknown)))

    def _write_keystore_file(self) -> None:
        """Seal the in-memory keystore and replace the file atomically.

        A keystore path that is a symbolic link is resolved once per locked
        operation (:func:`keystore_write_target`): the user's own link stays
        and the file it points to is replaced; a dangling link or somebody
        else's link is itself replaced by the new file, as up to 1.4.9. The
        lock is taken on the same resolution.
        """
        self._replacing_state = None
        # Update modification timestamp
        self.keystore_data["last_modified"] = (
            datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z"
        )

        # Saving always writes the current format (auto-upgrades legacy v1)
        self.keystore_data["version"] = self.KEYSTORE_VERSION

        # Add a test key for password verification if it doesn't exist
        if "test_key" not in self.keystore_data and self.master_key:
            test_data = b"Keystore password verification data"
            encrypted = self._encrypt_data(test_data)
            self.keystore_data["test_key"] = base64.b64encode(encrypted).decode("utf-8")

        # H4: authenticate the whole structure - computed last so the MAC
        # covers the final state of every field above
        self.keystore_data["integrity"] = {
            "alg": self.INTEGRITY_ALG,
            "mac": base64.b64encode(self._compute_integrity_mac()).decode("utf-8"),
        }

        # bytes, so that what is written is what is fingerprinted on every
        # platform (json.dumps escapes everything outside ASCII)
        payload = json.dumps(self.keystore_data, indent=2).encode("ascii")
        # gitlab#406: never write a keystore the next load would refuse
        self._refuse_unloadable_keystore(payload)

        # A new file with secure permissions and a name nobody else uses
        # (O_EXCL; the fixed "<keystore>.tmp" let two writers interleave)
        from .file_permissions import PermissionLevel, create_secure_file

        target, directory_fd = _write_target_and_directory(self.keystore_path)
        directory, name = os.path.split(target)
        temp_name = f".{name}.{secrets.token_hex(8)}.tmp"
        temp_path = os.path.join(directory, temp_name)
        if directory_fd is not None:
            # gitlab#405: created, replaced and synced relative to the
            # directory that was checked when the lock was taken
            fd = os.open(
                temp_name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                0o600,
                dir_fd=directory_fd,
            )
        else:
            fd = create_secure_file(temp_path, PermissionLevel.OWNER_ONLY, exclusive=True)
        replaced = False
        try:
            if directory_fd is not None:
                try:
                    os.fchmod(fd, 0o600)  # whatever the umask made of the mode
                except BaseException:
                    os.close(fd)
                    raise
            with os.fdopen(fd, "wb") as f:
                f.write(payload)
                f.flush()
                try:
                    os.fsync(f.fileno())
                except OSError:
                    pass  # not every file system can sync; the replace is still atomic
                written = _content_state(payload)

            # Atomically replace the original file
            # os.replace() works on both POSIX and Windows (os.rename fails on Windows if target exists)
            self._replacing_state = written
            if directory_fd is not None:
                os.replace(temp_name, name, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
            else:
                os.replace(temp_path, target)
            replaced = True
            self._disk_state = written
            # best effort: make the rename itself durable, or a power loss can
            # bring the old keystore back under a file that names a new key
            try:
                if directory_fd is not None:
                    os.fsync(directory_fd)
                else:
                    sync_fd = os.open(directory or ".", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                    try:
                        os.fsync(sync_fd)
                    finally:
                        os.close(sync_fd)
            except OSError:
                pass
        finally:
            if not replaced:
                if self._save_was_committed():
                    # interrupted right after the replace: the file is ours
                    self._disk_state = self._replacing_state
                else:
                    try:
                        if directory_fd is not None:
                            os.unlink(temp_name, dir_fd=directory_fd)
                        else:
                            os.unlink(temp_path)
                    except OSError:
                        pass

    def list_keys(self) -> List[Dict[str, Any]]:
        """
        List all keys in the keystore

        Returns:
            List of key information dictionaries

        Raises:
            KeystoreError: If the keystore hasn't been loaded
        """
        if not self.keystore_data:
            raise KeystoreError("Keystore not loaded")

        keys = []
        for key_id, key_data in self.keystore_data.get("keys", {}).items():
            # Extract non-sensitive information
            key_info = {
                "key_id": key_id,
                "algorithm": key_data.get("algorithm", "unknown"),
                "created": key_data.get("created", "unknown"),
                "description": key_data.get("description", ""),
                "tags": key_data.get("tags", []),
                "use_master_password": key_data.get("use_master_password", True),
                # Same test get_key applies. Callers that pick a key by its
                # dual-encryption status (auto_generate_pqc_key) filtered on
                # this field while it was never reported (gitlab#325).
                "dual_encryption": bool(
                    key_data.get("dual_encryption", False)
                    or key_data.get("from_dual_encrypted_file", False)
                ),
            }
            keys.append(key_info)

        # Sort by creation date, newest first
        return sorted(keys, key=lambda k: k.get("created", ""), reverse=True)

    def add_key(
        self,
        algorithm: str,
        public_key: bytes,
        private_key: bytes,
        description: str = "",
        tags: List[str] = None,
        use_master_password: bool = True,
        key_password: str = None,
        dual_encryption: bool = False,
        file_password: str = None,
    ) -> str:
        """
        Add a key to the keystore

        Args:
            algorithm: The PQC algorithm name
            public_key: The public key bytes
            private_key: The private key bytes
            description: Optional description of the key
            tags: Optional list of tags for the key
            use_master_password: Whether to use the master password or a separate one
            key_password: Password for the key if not using master password
            dual_encryption: Whether to use dual encryption with file password
            file_password: File password for dual encryption

        Returns:
            The key ID

        Raises:
            KeystoreError: If the keystore hasn't been loaded or master key is missing
        """
        if not self.keystore_data:
            raise KeystoreError("Keystore not loaded")

        if use_master_password and not self.master_key:
            raise KeystoreError("Master key not available")

        if not use_master_password and not key_password:
            raise KeystoreError("Key password required when not using master password")

        if dual_encryption and not file_password:
            raise KeystoreError("File password required for dual encryption")

        # Generate a new key ID
        key_id = str(uuid.uuid4())

        # Encode keys as base64 for storage
        public_key_b64 = base64.b64encode(public_key).decode("utf-8")

        # Apply dual encryption if enabled
        private_key_to_encrypt = private_key
        dual_encryption_salt = None

        if dual_encryption and file_password:
            try:
                # Generate a salt for file password key derivation
                dual_encryption_salt = os.urandom(16)

                # Determine security level
                security_level = KeystoreSecurityLevel(
                    self.keystore_data.get("security_level", "standard")
                )

                # Derive encryption key from file password
                file_encryption_key = self._derive_key(
                    file_password, dual_encryption_salt, security_level
                )

                # Use AES-GCM to encrypt the private key with the file key
                from cryptography.hazmat.primitives.ciphers.aead import AESGCM

                try:
                    # Generate a nonce for AES-GCM
                    nonce = os.urandom(12)

                    # Create the cipher with the file key
                    cipher = AESGCM(file_encryption_key)

                    # Encrypt the private key with AAD binding to key ID
                    aad = f"keystore:{key_id}:dual".encode("utf-8")
                    ciphertext = cipher.encrypt(nonce, private_key, aad)

                    # Combine the nonce and ciphertext
                    private_key_to_encrypt = nonce + ciphertext

                finally:
                    # Clean up on every path (gitlab#329 review)
                    secure_memzero(file_encryption_key)
            except Exception as e:
                raise KeystoreError(f"Failed to apply dual encryption: {e}")

        # Encrypt private key with keystore mechanism
        if use_master_password:
            encrypted_private_key = self._encrypt_data(private_key_to_encrypt)
        else:
            # Generate a key-specific salt
            key_salt = os.urandom(16)

            # Derive a key-specific encryption key
            # Determine security level
            security_level = KeystoreSecurityLevel(
                self.keystore_data.get("security_level", "standard")
            )
            key_encryption_key = self._derive_key(key_password, key_salt, security_level)

            try:
                # Encrypt with key-specific encryption key
                encrypted_private_key = self._encrypt_data_with_key(
                    private_key_to_encrypt, key_encryption_key
                )
            finally:
                # Clean up on every path (gitlab#329 review)
                secure_memzero(key_encryption_key)

        # Add to keystore
        self.keystore_data.setdefault("keys", {})
        self.keystore_data["keys"][key_id] = {
            "algorithm": algorithm,
            "created": datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z",
            "description": description,
            "tags": tags or [],
            "use_master_password": use_master_password,
            "public_key": public_key_b64,
            "private_key": base64.b64encode(encrypted_private_key).decode("utf-8"),
        }

        # Add salt if using separate password
        if not use_master_password:
            self.keystore_data["keys"][key_id]["salt"] = base64.b64encode(key_salt).decode("utf-8")

        # Add dual encryption flag and salt if using dual encryption
        if dual_encryption:
            self.keystore_data["keys"][key_id]["dual_encryption"] = True
            self.keystore_data["keys"][key_id]["dual_encryption_salt"] = base64.b64encode(
                dual_encryption_salt
            ).decode("utf-8")

        return key_id

    def get_key(
        self, key_id: str, key_password: str = None, file_password: str = None
    ) -> Tuple[bytes, bytes]:
        """
        Get a key from the keystore

        Args:
            key_id: The key ID
            key_password: Password for the key if not using master password
            file_password: File password for dual encryption

        Returns:
            Tuple of (public_key, private_key)

        Raises:
            KeystoreError: If the keystore hasn't been loaded
            KeyNotFoundError: If the key doesn't exist
            KeystorePasswordError: If the key password is incorrect
        """
        if not self.keystore_data:
            raise KeystoreError("Keystore not loaded")

        # Check key cache first - skip cache if file_password provided
        # as the cache doesn't store dual-encryption information
        if key_id in self._key_cache and file_password is None:
            cached_public, cached_private = self._key_cache[key_id]
            # The cache holds a wipeable bytearray (zeroed by close() /
            # clear_cache() / eviction). Callers receive an immutable bytes copy
            # because get_key's contract is bytes and the liboqs binding
            # (ctypes create_string_buffer) rejects a bytearray; that copy is a
            # residual the caller owns (gitlab#329).
            return cached_public, bytes(cached_private)

        # Get key from keystore
        if "keys" not in self.keystore_data or key_id not in self.keystore_data["keys"]:
            raise KeyNotFoundError(f"Key not found: {key_id}")

        key_data = self.keystore_data["keys"][key_id]

        # Get public key
        public_key = base64.b64decode(key_data["public_key"])

        # Get and decrypt private key
        encrypted_private_key = base64.b64decode(key_data["private_key"])

        use_master_password = key_data.get("use_master_password", True)

        # Check for dual encryption flags
        dual_encryption = key_data.get("dual_encryption", False) or key_data.get(
            "from_dual_encrypted_file", False
        )

        # Prepare file_password if it's provided
        file_password_bytes = None
        if file_password is not None:
            if isinstance(file_password, str):
                file_password_bytes = file_password.encode("utf-8")
            else:
                file_password_bytes = file_password

        # Validate file_password if dual encryption is enabled
        if dual_encryption and file_password is None:
            raise KeystoreError("File password required for dual-encrypted key")

        # gitlab#131 F18: a file_password is only ever supplied when the caller
        # believes the file is dual-encrypted (every call site gates it on the
        # file's dual_encryption metadata flag). If the keystore ENTRY is not
        # actually dual-encrypted, that is a file/keystore mismatch: the dual
        # AES-GCM block below would be skipped and the file password silently
        # ignored — accepting ANY file password. This used to be caught only by
        # the weak 10k-PBKDF2 pre-check in keystore_wrapper (now removed); fail
        # closed here so the file password can never slip through unauthenticated.
        if file_password is not None and not dual_encryption:
            raise KeystoreError(
                "Dual-encryption mismatch: a file password was supplied but the "
                "keystore key entry is not dual-encrypted; refusing to decrypt "
                "(the file password cannot be authenticated)."
            )

        if use_master_password:
            if not self.master_key:
                raise KeystoreError("Master key not available")

            # Decrypt with master key
            try:
                private_key = self._decrypt_data(encrypted_private_key)
            except Exception as e:
                raise KeystoreError(f"Failed to decrypt private key: {e}")
        else:
            # Using key-specific password
            if not key_password:
                raise KeystoreError("Key password required")

            # Get key salt
            if "salt" not in key_data:
                raise KeystoreCorruptedError("Key missing salt")

            key_salt = base64.b64decode(key_data["salt"])

            # Determine security level
            security_level = KeystoreSecurityLevel(
                self.keystore_data.get("security_level", "standard")
            )

            # Derive key-specific encryption key
            key_encryption_key = self._derive_key(key_password, key_salt, security_level)

            # Decrypt with key-specific encryption key
            try:
                try:
                    private_key = self._decrypt_data_with_key(
                        encrypted_private_key, key_encryption_key
                    )
                except Exception:
                    raise KeystorePasswordError("Incorrect key password")
            finally:
                # Clean up on every path (gitlab#329 review)
                secure_memzero(key_encryption_key)

        # Handle dual encryption if needed
        if dual_encryption:
            try:
                # Extract the dual encryption salt
                if "dual_encryption_salt" not in key_data:
                    raise KeystoreError(
                        "Missing dual encryption salt - make sure the key was created with dual encryption"
                    )

                dual_salt = base64.b64decode(key_data["dual_encryption_salt"])

                # Determine security level
                security_level = KeystoreSecurityLevel(
                    self.keystore_data.get("security_level", "standard")
                )

                # Derive file encryption key from file_password
                file_encryption_key = self._derive_key(file_password, dual_salt, security_level)

                # Import necessary AEAD cipher for decryption
                from cryptography.hazmat.primitives.ciphers.aead import AESGCM

                # For dual-encrypted keys, we expect:
                # [12-byte nonce][ciphertext]
                nonce = private_key[:12]
                ciphertext = private_key[12:]

                try:
                    # Create the cipher with the file key
                    cipher = AESGCM(file_encryption_key)
                    try:
                        # Decrypt with AAD binding to key ID, fall back to no-AAD for legacy
                        aad = f"keystore:{key_id}:dual".encode("utf-8")
                        try:
                            private_key = cipher.decrypt(nonce, ciphertext, aad)
                        except Exception:
                            # Legacy key encrypted without AAD
                            private_key = cipher.decrypt(nonce, ciphertext, None)
                    except Exception:
                        # this is a file password error
                        raise KeystorePasswordError(
                            "Incorrect file password for dual-encrypted key"
                        )
                finally:
                    # Clean up on every path (gitlab#329 review)
                    secure_memzero(file_encryption_key)
            except Exception as e:
                if isinstance(e, KeystorePasswordError):
                    raise  # Re-raise password errors
                raise KeystoreError(f"Failed to handle dual encryption: {e}")

        # Cache the key pair if not using dual encryption. The cached copy is
        # a bytearray so close()/clear_cache() can really zero it; the bytes
        # returned to the caller (the AEAD's output) stay a caller-owned
        # residual (gitlab#329).
        if not dual_encryption:
            self._key_cache[key_id] = (public_key, bytearray(private_key))

        return public_key, private_key

    def remove_key(self, key_id: str) -> bool:
        """
        Remove a key from the keystore

        Args:
            key_id: The key ID to remove

        Returns:
            True if the key was removed, False if it didn't exist

        Raises:
            KeystoreError: If the keystore hasn't been loaded
        """
        if not self.keystore_data:
            raise KeystoreError("Keystore not loaded")

        # Remove from keystore
        if "keys" in self.keystore_data and key_id in self.keystore_data["keys"]:
            del self.keystore_data["keys"][key_id]

            # Remove from cache (wiping the cached private key - gitlab#329)
            self._wipe_cached_key(key_id)

            return True
        return False

    def change_master_password(self, old_password: str, new_password: str) -> None:
        """
        Change the master password for the keystore

        Args:
            old_password: Current master password
            new_password: New master password

        Raises:
            KeystorePasswordError: If the old password is incorrect
            KeystoreIntegrityError, KeystoreCorruptedError, ...: propagated
                from the re-load of the on-disk keystore. On ANY failure the
                in-memory state from before the call (keystore data and the
                original master key -- possibly still unloaded, as when the
                CLI calls this on a fresh object) is restored, every key
                derived during the call is wiped, and the private-key cache
                is wiped and emptied (gitlab#379).
        """
        # Reload the keystore with the old password to verify it. Keep the
        # pre-call state so it can be restored on every failure path.
        original_keystore_data = self.keystore_data
        original_master_key = self.master_key
        original_disk_state = self._disk_state
        reloaded_master_key = None
        new_master_key = None
        succeeded = False
        self._replacing_state = None

        # gitlab#382: one writer at a time from the re-load to the save
        lock = contextlib.ExitStack()
        try:
            lock.enter_context(keystore_write_lock(self.keystore_path))
            try:
                self.load_keystore(old_password)
            except KeystorePasswordError:
                raise KeystorePasswordError("Incorrect old password")

            # load_keystore re-derived the (same) old master key into a new
            # buffer. It is wiped in `finally` once it is provably no longer
            # referenced by this object (gitlab#329 / gitlab#379).
            reloaded_master_key = self.master_key

            # Generate a new salt
            new_salt = os.urandom(16)

            # Get security level
            security_level = KeystoreSecurityLevel(
                self.keystore_data.get("security_level", "standard")
            )

            # Derive new master key
            new_master_key = self._derive_master_key(new_password, new_salt, security_level)

            # Reencrypt all keys that use the master password
            keys_to_reencrypt = []
            for key_id, key_data in self.keystore_data.get("keys", {}).items():
                if key_data.get("use_master_password", True):
                    # Get the key
                    public_key, private_key = self.get_key(key_id)
                    keys_to_reencrypt.append((key_id, public_key, private_key))

            # Update encryption parameters
            self.keystore_data["encryption"]["salt"] = base64.b64encode(new_salt).decode("utf-8")

            # Switch to new master key
            self.master_key = new_master_key

            # Reencrypt keys
            for key_id, public_key, private_key in keys_to_reencrypt:
                # Encrypt with new master key
                encrypted_private_key = self._encrypt_data(private_key)

                # Update keystore
                self.keystore_data["keys"][key_id]["private_key"] = base64.b64encode(
                    encrypted_private_key
                ).decode("utf-8")

            # Update the test key
            if "test_key" in self.keystore_data:
                test_data = b"Keystore password verification data"
                encrypted = self._encrypt_data(test_data)
                self.keystore_data["test_key"] = base64.b64encode(encrypted).decode("utf-8")

            # Save the keystore
            self.save_keystore()
            succeeded = True
        finally:
            lock.close()
            if not succeeded and self._save_was_committed():
                # gitlab#381: an asynchronous exception (Ctrl-C) arrived after
                # the file was replaced but before that was recorded. The
                # file IS sealed under the new password, so the in-memory
                # state must follow it; restoring the old key would leave an
                # object that can no longer write a valid keystore.
                succeeded = True
            if succeeded:
                # The new master key is installed; the original and the
                # re-derived old key are no longer referenced by this object.
                # Real in-place wipes: the master keys are bytearrays.
                if original_master_key is not None and original_master_key is not self.master_key:
                    secure_memzero(original_master_key)
                if reloaded_master_key is not None and reloaded_master_key is not self.master_key:
                    secure_memzero(reloaded_master_key)
                # get_key() repopulated the plaintext private-key cache while
                # re-encrypting; do not keep every key resident (review)
                self.clear_cache()
            else:
                # Failure anywhere (wrong old password, integrity / corruption
                # error from the re-load, re-encryption or save error): wipe
                # every key derived during this call, wipe and empty the
                # private-key cache that get_key() repopulated, and restore the
                # pre-call in-memory state so the original master key stays
                # referenced (and usable) rather than lingering unwiped in the
                # heap (gitlab#379). The on-disk file has not been rewritten.
                if (
                    reloaded_master_key is not None
                    and reloaded_master_key is not original_master_key
                ):
                    secure_memzero(reloaded_master_key)
                if new_master_key is not None and new_master_key is not original_master_key:
                    secure_memzero(new_master_key)
                self.clear_cache()
                self.keystore_data = original_keystore_data
                self.master_key = original_master_key
                self._disk_state = original_disk_state

    def change_key_password(
        self,
        key_id: str,
        old_password: str,
        new_password: str,
        use_master_password: bool = None,
    ) -> None:
        """
        Change the password for a specific key

        Args:
            key_id: The key ID
            old_password: Current key password if not using master password
            new_password: New key password if not switching to master password
            use_master_password: Whether to use the master password (None = keep current setting)

        Raises:
            KeystoreError: If the keystore hasn't been loaded
            KeyNotFoundError: If the key doesn't exist
            KeystorePasswordError: If the old password is incorrect
        """
        if not self.keystore_data:
            raise KeystoreError("Keystore not loaded")

        # Get key from keystore
        if "keys" not in self.keystore_data or key_id not in self.keystore_data["keys"]:
            raise KeyNotFoundError(f"Key not found: {key_id}")

        key_data = self.keystore_data["keys"][key_id]

        # Check if we're changing how the key is encrypted
        current_uses_master = key_data.get("use_master_password", True)
        new_uses_master = (
            use_master_password if use_master_password is not None else current_uses_master
        )

        # Get the key with the old password
        try:
            public_key, private_key = self.get_key(
                key_id, old_password if not current_uses_master else None
            )
        except KeystorePasswordError:
            raise KeystorePasswordError("Incorrect old password")

        # If switching to or staying with key-specific password, check that it's provided
        if not new_uses_master and not new_password:
            raise KeystoreError("New key password required")

        # Reencrypt the key
        if new_uses_master:
            # Using master password
            if not self.master_key:
                raise KeystoreError("Master key not available")

            encrypted_private_key = self._encrypt_data(private_key)

            # Remove salt if it exists
            if "salt" in key_data:
                del key_data["salt"]
        else:
            # Using key-specific password
            # Generate a new salt
            key_salt = os.urandom(16)

            # Determine security level
            security_level = KeystoreSecurityLevel(
                self.keystore_data.get("security_level", "standard")
            )

            # Derive key-specific encryption key
            key_encryption_key = self._derive_key(new_password, key_salt, security_level)

            try:
                # Encrypt with key-specific encryption key
                encrypted_private_key = self._encrypt_data_with_key(private_key, key_encryption_key)
            finally:
                # Clean up on every path (gitlab#329 review)
                secure_memzero(key_encryption_key)

            # Add salt
            key_data["salt"] = base64.b64encode(key_salt).decode("utf-8")

        # Update keystore
        key_data["use_master_password"] = new_uses_master
        key_data["private_key"] = base64.b64encode(encrypted_private_key).decode("utf-8")

        # Remove from cache (wiping the cached private key - gitlab#329)
        self._wipe_cached_key(key_id)

        # Save the keystore
        self.save_keystore()

    def set_default_key(self, key_id: str) -> None:
        """
        Set a key as the default for its algorithm

        Args:
            key_id: The key ID to set as default

        Raises:
            KeystoreError: If the keystore hasn't been loaded
            KeyNotFoundError: If the key doesn't exist
        """
        if not self.keystore_data:
            raise KeystoreError("Keystore not loaded")

        # Get key from keystore
        if "keys" not in self.keystore_data or key_id not in self.keystore_data["keys"]:
            raise KeyNotFoundError(f"Key not found: {key_id}")

        key_data = self.keystore_data["keys"][key_id]
        algorithm = key_data.get("algorithm", "unknown")

        # Set as default
        self.keystore_data.setdefault("defaults", {})
        self.keystore_data["defaults"][algorithm] = key_id

        # Save the keystore
        self.save_keystore()

    def update_key(
        self,
        key_id: str,
        algorithm: str = None,
        public_key: bytes = None,
        private_key: bytes = None,
        description: str = None,
        tags: List[str] = None,
        dual_encryption: bool = None,
        file_password: str = None,
    ) -> bool:
        """
        Update an existing key in the keystore

        Args:
            key_id: The key ID to update
            algorithm: New algorithm name (or None to keep existing)
            public_key: New public key (or None to keep existing)
            private_key: New private key (or None to keep existing)
            description: New description (or None to keep existing)
            tags: New tags (or None to keep existing)
            dual_encryption: Whether to use dual encryption
            file_password: File password for dual encryption

        Returns:
            bool: True if update was successful

        Raises:
            KeystoreError: If the keystore hasn't been loaded or key doesn't exist
        """
        if not self.keystore_data:
            raise KeystoreError("Keystore not loaded")

        # Get key from keystore
        if "keys" not in self.keystore_data or key_id not in self.keystore_data["keys"]:
            raise KeyNotFoundError(f"Key not found: {key_id}")

        key_data = self.keystore_data["keys"][key_id]

        # Check dual encryption status
        current_dual_encryption = key_data.get("dual_encryption", False)
        new_dual_encryption = (
            dual_encryption if dual_encryption is not None else current_dual_encryption
        )

        # If enabling dual encryption, make sure file password is provided
        if new_dual_encryption and not current_dual_encryption and not file_password:
            raise KeystoreError("File password required to enable dual encryption")

        # If updating private key, handle encryption
        if private_key is not None:
            # If using dual encryption, encrypt with file password first
            private_key_to_encrypt = private_key

            if new_dual_encryption:
                try:
                    # Generate a salt for file password key derivation or use existing
                    if "dual_encryption_salt" in key_data:
                        dual_encryption_salt = base64.b64decode(key_data["dual_encryption_salt"])
                    else:
                        dual_encryption_salt = os.urandom(16)

                    # Determine security level
                    security_level = KeystoreSecurityLevel(
                        self.keystore_data.get("security_level", "standard")
                    )

                    # Derive encryption key from file password
                    file_encryption_key = self._derive_key(
                        file_password, dual_encryption_salt, security_level
                    )

                    # Use AES-GCM to encrypt the private key with the file key
                    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

                    try:
                        # Generate a nonce for AES-GCM
                        nonce = os.urandom(12)

                        # Create the cipher with the file key
                        cipher = AESGCM(file_encryption_key)

                        # Encrypt the private key with AAD binding to key ID
                        aad = f"keystore:{key_id}:dual".encode("utf-8")
                        ciphertext = cipher.encrypt(nonce, private_key, aad)

                        # Combine the nonce and ciphertext
                        private_key_to_encrypt = nonce + ciphertext

                    finally:
                        # Clean up on every path (gitlab#329 review)
                        secure_memzero(file_encryption_key)

                    # Update dual encryption flag and salt
                    key_data["dual_encryption"] = True
                    key_data["dual_encryption_salt"] = base64.b64encode(
                        dual_encryption_salt
                    ).decode("utf-8")
                except Exception as e:
                    raise KeystoreError(f"Failed to apply dual encryption: {e}")

            # Encrypt with keystore mechanism (always uses master password for simplicity)
            encrypted_private_key = self._encrypt_data(private_key_to_encrypt)

            # Update the private key
            key_data["private_key"] = base64.b64encode(encrypted_private_key).decode("utf-8")

            # Remove from cache (wiping the cached private key - gitlab#329)
            self._wipe_cached_key(key_id)

        # Update other fields if provided
        if algorithm is not None:
            key_data["algorithm"] = algorithm

        if public_key is not None:
            key_data["public_key"] = base64.b64encode(public_key).decode("utf-8")

        if description is not None:
            key_data["description"] = description

        if tags is not None:
            key_data["tags"] = tags

        # Save the keystore
        self.save_keystore()

        return True

    def key_has_dual_encryption(self, key_id: str) -> bool:
        """
        Check if a key uses dual encryption

        Args:
            key_id: The key ID to check

        Returns:
            bool: True if the key uses dual encryption

        Raises:
            KeystoreError: If the keystore hasn't been loaded
            KeyNotFoundError: If the key doesn't exist
        """
        if not self.keystore_data:
            raise KeystoreError("Keystore not loaded")

        # Get key from keystore
        if "keys" not in self.keystore_data or key_id not in self.keystore_data["keys"]:
            raise KeyNotFoundError(f"Key not found: {key_id}")

        key_data = self.keystore_data["keys"][key_id]
        return key_data.get("dual_encryption", False)

    def _key_has_dual_encryption_flag(self, key_id: str, value: bool = True) -> None:
        """
        Mark a key as coming from a dual-encrypted file (metadata flag only)

        Args:
            key_id: The key ID to mark
            value: Flag value to set

        Raises:
            KeystoreError: If the keystore hasn't been loaded
            KeyNotFoundError: If the key doesn't exist
        """
        if not self.keystore_data:
            raise KeystoreError("Keystore not loaded")

        # Get key from keystore
        if "keys" not in self.keystore_data or key_id not in self.keystore_data["keys"]:
            raise KeyNotFoundError(f"Key not found: {key_id}")

        # Set the flag and save
        self.keystore_data["keys"][key_id]["from_dual_encrypted_file"] = value
        self.save_keystore()

    def get_default_key(self, algorithm: str, key_password: str = None) -> Tuple[str, bytes, bytes]:
        """
        Get the default key for an algorithm

        Args:
            algorithm: The algorithm name
            key_password: Password for the key if not using master password

        Returns:
            Tuple of (key_id, public_key, private_key)

        Raises:
            KeystoreError: If the keystore hasn't been loaded
            KeyNotFoundError: If no default key exists for the algorithm
        """
        if not self.keystore_data:
            raise KeystoreError("Keystore not loaded")

        # Check if default exists
        if "defaults" not in self.keystore_data or algorithm not in self.keystore_data["defaults"]:
            raise KeyNotFoundError(f"No default key for algorithm: {algorithm}")

        key_id = self.keystore_data["defaults"][algorithm]

        # Check if key exists
        if "keys" not in self.keystore_data or key_id not in self.keystore_data["keys"]:
            raise KeyNotFoundError(f"Default key not found: {key_id}")

        # Get the key
        public_key, private_key = self.get_key(key_id, key_password)

        return key_id, public_key, private_key

    def export_key(
        self, key_id: str, key_password: str = None, include_private: bool = True
    ) -> Dict[str, Any]:
        """
        Export a key from the keystore

        Args:
            key_id: The key ID to export
            key_password: Password for the key if not using master password
            include_private: Whether to include the private key

        Returns:
            Dictionary with key data

        Raises:
            KeystoreError: If the keystore hasn't been loaded
            KeyNotFoundError: If the key doesn't exist
        """
        if not self.keystore_data:
            raise KeystoreError("Keystore not loaded")

        # Get key from keystore
        if "keys" not in self.keystore_data or key_id not in self.keystore_data["keys"]:
            raise KeyNotFoundError(f"Key not found: {key_id}")

        key_data = self.keystore_data["keys"][key_id]

        # Get public key
        public_key = base64.b64decode(key_data["public_key"])

        result = {
            "algorithm": key_data.get("algorithm", "unknown"),
            "created": key_data.get("created", "unknown"),
            "description": key_data.get("description", ""),
            "tags": key_data.get("tags", []),
            "public_key": base64.b64encode(public_key).decode("utf-8"),
        }

        # Include private key if requested
        if include_private:
            # Get private key
            _, private_key = self.get_key(key_id, key_password)
            result["private_key"] = base64.b64encode(private_key).decode("utf-8")

        return result

    def import_key(
        self,
        key_data: Dict[str, Any],
        description: str = None,
        tags: List[str] = None,
        use_master_password: bool = True,
        key_password: str = None,
    ) -> str:
        """
        Import a key into the keystore

        Args:
            key_data: Dictionary with key data
            description: Optional description to override imported description
            tags: Optional tags to override imported tags
            use_master_password: Whether to use the master password
            key_password: Password for the key if not using master password

        Returns:
            The key ID

        Raises:
            KeystoreError: If the keystore hasn't been loaded
            ValueError: If the key data is invalid
        """
        if not self.keystore_data:
            raise KeystoreError("Keystore not loaded")

        # Validate key data
        if "algorithm" not in key_data:
            raise ValueError("Missing algorithm in key data")

        if "public_key" not in key_data:
            raise ValueError("Missing public key in key data")

        if "private_key" not in key_data:
            raise ValueError("Missing private key in key data")

        # Decode keys
        try:
            public_key = base64.b64decode(key_data["public_key"])
            private_key = base64.b64decode(key_data["private_key"])
        except Exception as e:
            raise ValueError(f"Invalid key format: {e}")

        # Add the key
        return self.add_key(
            algorithm=key_data["algorithm"],
            public_key=public_key,
            private_key=private_key,
            description=description or key_data.get("description", ""),
            tags=tags or key_data.get("tags", []),
            use_master_password=use_master_password,
            key_password=key_password,
        )

    def clear_cache(self) -> None:
        """Wipe every cached private key in place, then empty the cache.

        Rebinding ``_key_cache = {}`` alone left the old buffers intact in the
        heap (gitlab#329); the cache holds bytearrays precisely so this wipe
        is real.
        """
        for _key_id, (_public, private) in list(self._key_cache.items()):
            secure_memzero(private)
        self._key_cache.clear()

    def _derive_integrity_key(self) -> bytearray:
        """
        Derive the keystore integrity MAC key from the master key

        The master key itself is used directly as the AES-GCM key for
        private-key encryption, so the MAC uses a domain-separated subkey.

        Returns:
            The 32-byte HMAC key as a bytearray (the caller wipes it)

        Raises:
            KeystoreError: If the master key is not available
        """
        if not self.master_key:
            raise KeystoreError("Master key not available")

        # hmac accepts the bytearray master key directly - the former
        # bytes(self.master_key) was another unwiped heap copy of the master
        # key (gitlab#329). The digest itself is bytes (residual); it is wrapped
        # so the working copy can be wiped by _compute_integrity_mac.
        return bytearray(
            hmac.new(self.master_key, self.INTEGRITY_KEY_LABEL, hashlib.sha256).digest()
        )

    def _compute_integrity_mac(self) -> bytes:
        """
        Compute the integrity MAC over the keystore structure

        The MAC covers the canonical JSON serialization (sorted keys, fixed
        separators) of the entire keystore except the integrity field itself.

        Returns:
            The 32-byte HMAC-SHA256 value
        """
        payload = {k: v for k, v in self.keystore_data.items() if k != "integrity"}
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        integrity_key = self._derive_integrity_key()
        try:
            return hmac.new(integrity_key, canonical, hashlib.sha256).digest()
        finally:
            secure_memzero(integrity_key)

    def _verify_integrity(self) -> None:
        """
        Verify the integrity MAC of a loaded v2 keystore

        Must be called before any field of the keystore is trusted. On MAC
        mismatch the test_key is used to distinguish a wrong password from
        tampering. Note: if the test_key itself was tampered with, the
        failure is reported as a password error - either way loading fails
        closed.

        Raises:
            KeystoreIntegrityError: If the keystore was tampered with
            KeystorePasswordError: If the password is incorrect
        """
        integrity = self.keystore_data.get("integrity")
        mac_valid = False
        if isinstance(integrity, dict) and integrity.get("alg") == self.INTEGRITY_ALG:
            try:
                expected_mac = base64.b64decode(integrity["mac"])
                mac_valid = hmac.compare_digest(self._compute_integrity_mac(), expected_mac)
            except (KeyError, TypeError, ValueError):
                mac_valid = False

        if mac_valid:
            return

        # Distinguish wrong password from tampering: with the wrong password
        # the master key is wrong, so the test_key cannot decrypt either
        if "test_key" in self.keystore_data:
            try:
                self._decrypt_data(base64.b64decode(self.keystore_data["test_key"]))
            except Exception:
                self._wipe_master_key()
                self.keystore_data = None
                raise KeystorePasswordError("Incorrect keystore password")

        self._wipe_master_key()
        self.keystore_data = None
        raise KeystoreIntegrityError(
            "Keystore integrity verification failed - the file was tampered with or corrupted"
        )

    def _derive_master_key(
        self, password: str, salt: bytes, security_level: KeystoreSecurityLevel
    ) -> bytearray:
        """
        Derive the master key from the password

        Args:
            password: The master password
            salt: The salt for key derivation
            security_level: The security level for parameters

        Returns:
            The derived key
        """
        return self._derive_key(password, salt, security_level)

    def _derive_key(
        self, password: str, salt: bytes, security_level: KeystoreSecurityLevel
    ) -> bytearray:
        """
        Derive an encryption key from a password

        Args:
            password: The password
            salt: The salt for key derivation
            security_level: The security level for parameters

        Returns:
            The derived key as a bytearray, so the caller's secure_memzero()
            is a real in-place wipe (gitlab#329). The KDF's own bytes output
            (and the transient password.encode() bytes) are unavoidable
            residuals.
        """
        # Get parameters for the security level
        params = self.SECURITY_PARAMS[security_level]

        # First try Argon2
        try:
            from argon2 import low_level

            key = low_level.hash_secret_raw(
                password.encode("utf-8"),
                salt,
                time_cost=params["argon2_time_cost"],
                memory_cost=params["argon2_memory_cost"],
                parallelism=params["argon2_parallelism"],
                hash_len=32,
                type=low_level.Type.ID,
            )
            return bytearray(key)
        except ImportError:
            # Fall back to PBKDF2 with warning
            import hashlib

            logger.warning(
                "argon2-cffi not available — falling back to PBKDF2-HMAC-SHA256 "
                "for keystore key derivation. Install argon2-cffi for stronger protection."
            )
            key = hashlib.pbkdf2_hmac(
                "sha256",
                password.encode("utf-8"),
                salt,
                params["pbkdf2_iterations"],
                dklen=32,
            )
            return bytearray(key)

    def _encrypt_data(self, data: bytes) -> bytes:
        """
        Encrypt data with the master key

        Args:
            data: The data to encrypt

        Returns:
            The encrypted data

        Raises:
            KeystoreError: If the master key is not available
        """
        if not self.master_key:
            raise KeystoreError("Master key not available")

        return self._encrypt_data_with_key(data, self.master_key)

    def _decrypt_data(self, encrypted_data: bytes) -> bytes:
        """
        Decrypt data with the master key

        Args:
            encrypted_data: The encrypted data

        Returns:
            The decrypted data

        Raises:
            KeystoreError: If the master key is not available
        """
        if not self.master_key:
            raise KeystoreError("Master key not available")

        return self._decrypt_data_with_key(encrypted_data, self.master_key)

    def _encrypt_data_with_key(self, data: bytes, key: bytes) -> bytes:
        """
        Encrypt data with a key

        Args:
            data: The data to encrypt
            key: The encryption key

        Returns:
            The encrypted data
        """
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            # Generate a random nonce
            nonce = os.urandom(12)

            # Encrypt the data
            aes = AESGCM(key)
            ciphertext = aes.encrypt(nonce, data, None)

            # Combine nonce and ciphertext
            return nonce + ciphertext
        except ImportError:
            # Fall back to Fernet
            from cryptography.fernet import Fernet

            # Adjust key if needed
            if len(key) != 32:
                key = hashlib.sha256(key).digest()

            # Create a Fernet object
            f = Fernet(base64.urlsafe_b64encode(key))

            # Encrypt the data
            return f.encrypt(data)

    def _decrypt_data_with_key(self, encrypted_data: bytes, key: bytes) -> bytes:
        """
        Decrypt data with a key

        Args:
            encrypted_data: The encrypted data
            key: The encryption key

        Returns:
            The decrypted data
        """
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            # Split nonce and ciphertext
            nonce = encrypted_data[:12]
            ciphertext = encrypted_data[12:]

            # Decrypt the data
            aes = AESGCM(key)
            return aes.decrypt(nonce, ciphertext, None)
        except ImportError:
            # Fall back to Fernet
            from cryptography.fernet import Fernet

            # Adjust key if needed
            if len(key) != 32:
                key = hashlib.sha256(key).digest()

            # Create a Fernet object
            f = Fernet(base64.urlsafe_b64encode(key))

            # Decrypt the data
            return f.decrypt(encrypted_data)


def get_key_from_keystore(
    keystore_path: str,
    key_id: str,
    keystore_password: str,
    key_password: str = None,
    quiet: bool = False,
    file_password: str = None,
) -> Tuple[bytes, bytes]:
    """
    Get a key from a keystore (convenience function)

    Args:
        keystore_path: Path to the keystore
        key_id: The key ID
        keystore_password: Password for the keystore
        key_password: Password for the key if not using master password
        quiet: Whether to suppress output
        file_password: File password for dual encryption

    Returns:
        Tuple of (public_key, private_key)
    """
    # Load the keystore
    keystore = PQCKeystore(keystore_path)
    try:
        keystore.load_keystore(keystore_password)
    except Exception as e:
        if not quiet:
            eprint(f"Error loading keystore: {sanitize_for_display(str(e))}")
        raise

    # Get the key
    try:
        public_key, private_key = keystore.get_key(key_id, key_password, file_password)
    except Exception as e:
        if not quiet:
            eprint(f"Error getting key: {sanitize_for_display(str(e))}")
        raise
    finally:
        # Clear the cache for security
        keystore.clear_cache()

    return public_key, private_key


def add_key_to_keystore(
    keystore_path: str,
    algorithm: str,
    public_key: bytes,
    private_key: bytes,
    keystore_password: str,
    description: str = "",
    tags: List[str] = None,
    use_master_password: bool = True,
    key_password: str = None,
    create_if_missing: bool = False,
    security_level: str = "standard",
    quiet: bool = False,
    dual_encryption: bool = False,
    file_password: str = None,
) -> str:
    """
    Add a key to a keystore (convenience function)

    Args:
        keystore_path: Path to the keystore
        algorithm: The PQC algorithm name
        public_key: The public key bytes
        private_key: The private key bytes
        keystore_password: Password for the keystore
        description: Optional description of the key
        tags: Optional list of tags for the key
        use_master_password: Whether to use the master password or a separate one
        key_password: Password for the key if not using master password
        create_if_missing: Whether to create the keystore if it doesn't exist
        security_level: Security level for new keystores ("standard", "high", "paranoid")
        quiet: Whether to suppress output
        dual_encryption: Whether to use dual encryption with file password
        file_password: File password for dual encryption

    Returns:
        The key ID
    """
    # gitlab#382: one writer at a time from the load to the save
    with keystore_write_lock(keystore_path):
        return _add_key_to_keystore_locked(
            keystore_path=keystore_path,
            algorithm=algorithm,
            public_key=public_key,
            private_key=private_key,
            keystore_password=keystore_password,
            description=description,
            tags=tags,
            use_master_password=use_master_password,
            key_password=key_password,
            create_if_missing=create_if_missing,
            security_level=security_level,
            quiet=quiet,
            dual_encryption=dual_encryption,
            file_password=file_password,
        )


def _add_key_to_keystore_locked(
    keystore_path: str,
    algorithm: str,
    public_key: bytes,
    private_key: bytes,
    keystore_password: str,
    description: str = "",
    tags: List[str] = None,
    use_master_password: bool = True,
    key_password: str = None,
    create_if_missing: bool = False,
    security_level: str = "standard",
    quiet: bool = False,
    dual_encryption: bool = False,
    file_password: str = None,
) -> str:
    """Body of :func:`add_key_to_keystore`; the caller holds the keystore lock."""
    # Create or load the keystore
    keystore = PQCKeystore(keystore_path)

    if os.path.exists(keystore_path):
        try:
            keystore.load_keystore(keystore_password)
        except Exception as e:
            if not quiet:
                eprint(f"Error loading keystore: {sanitize_for_display(str(e))}")
            raise
    elif create_if_missing:
        try:
            security = KeystoreSecurityLevel(security_level)
            keystore.create_keystore(keystore_password, security)
        except Exception as e:
            if not quiet:
                eprint(f"Error creating keystore: {sanitize_for_display(str(e))}")
            raise
    else:
        raise FileNotFoundError(f"Keystore not found at {keystore_path}")

    # Add the key
    try:
        key_id = keystore.add_key(
            algorithm=algorithm,
            public_key=public_key,
            private_key=private_key,
            description=description,
            tags=tags,
            use_master_password=use_master_password,
            key_password=key_password,
            dual_encryption=dual_encryption,
            file_password=file_password,
        )

        # Save the keystore
        keystore.save_keystore()
    except Exception as e:
        if not quiet:
            eprint(f"Error adding key: {sanitize_for_display(str(e))}")
        raise
    finally:
        # Clear the cache for security
        keystore.clear_cache()

    return key_id


#: Commands the parser knows but the tool does not carry out, with the way out.
UNIMPLEMENTED_COMMANDS = {
    "import-key": "use import-qr, or PQCKeystore.import_key from Python",
    "export-key": "use export-qr, or PQCKeystore.export_key from Python",
}


def main():
    """
    Main CLI entrypoint for keystore management
    """
    parser = argparse.ArgumentParser(description="PQC Keystore Management")

    # Common arguments
    parser.add_argument("--keystore", help="Path to the keystore file", default="keystore.pqc")
    parser.add_argument("--keystore-password", help="Password for the keystore")
    parser.add_argument("--keystore-password-file", help="File containing the keystore password")
    parser.add_argument(
        "--force-password",
        action="store_true",
        help="Accept a new keystore, key or USB master password that does not meet "
        "the password policy (not recommended)",
    )
    parser.add_argument("--quiet", action="store_true", help="Suppress non-error output")

    # Subcommands
    subparsers = parser.add_subparsers(dest="command", help="Command to execute")

    # Create keystore
    create_parser = subparsers.add_parser("create", help="Create a new keystore")
    create_parser.add_argument(
        "--keystore-standard",
        action="store_true",
        help="Use standard security settings (default)",
    )
    create_parser.add_argument(
        "--keystore-high-security",
        action="store_true",
        help="Use high security settings",
    )
    create_parser.add_argument(
        "--keystore-paranoid",
        action="store_true",
        help="Use paranoid security settings",
    )
    create_parser.add_argument("--force", action="store_true", help="Overwrite existing keystore")

    # Add key
    add_parser = subparsers.add_parser(
        "add-key",
        help="Generate a new key pair and add it to the keystore (prints the key ID)",
    )
    add_parser.add_argument(
        "algorithm",
        type=_add_key_algorithm,
        help="Key type: " + ", ".join(ADD_KEY_ALGORITHMS),
    )
    add_parser.add_argument(
        "--key-description",
        type=_key_description_arg,
        help=f"Description of the key (at most {KEY_DESCRIPTION_MAX} characters)",
    )
    add_parser.add_argument(
        "--key-tags",
        type=_key_tags_arg,
        help=f"Comma-separated list of tags (at most {KEY_TAGS_MAX}; letters, digits, "
        f"'_' and '-', at most {KEY_TAG_LENGTH_MAX} characters each)",
    )

    # List keys
    list_parser = subparsers.add_parser("list-keys", help="List keys in the keystore")
    list_parser.add_argument("--json", action="store_true", help="Output as JSON")

    # Remove key
    remove_parser = subparsers.add_parser("remove-key", help="Remove a key from the keystore")
    remove_parser.add_argument("key_id", help="The key ID to remove")

    # Set default key
    default_parser = subparsers.add_parser(
        "set-default", help="Set a key as the default for its algorithm"
    )
    default_parser.add_argument("key_id", help="The key ID to set as default")

    # Change master password
    chpass_parser = subparsers.add_parser(
        "change-master-password", help="Change the master password"
    )

    # Change key password
    chkey_parser = subparsers.add_parser("change-key-password", help="Change a key password")
    chkey_parser.add_argument("key_id", help="The key ID to change")
    chkey_parser.add_argument(
        "--convert-key-to-master",
        action="store_true",
        help="Convert to using the master password",
    )
    chkey_parser.add_argument(
        "--convert-key-to-separate",
        action="store_true",
        help="Convert to using a separate password",
    )

    # Keystore info
    info_parser = subparsers.add_parser("info", help="Show keystore information")

    # Migrate legacy keystore
    migrate_parser = subparsers.add_parser(
        "migrate",
        help="Upgrade a legacy/unauthenticated (v1) keystore to the authenticated v2 format",
    )

    # Import key
    import_parser = subparsers.add_parser(
        "import-key", help="Not implemented (use import-qr or the Python API)"
    )
    import_parser.add_argument("key_file", help="Path to the key file")
    import_parser.add_argument("--key-file-password", help="Password for the key file")
    import_parser.add_argument("--key-description", help="Description for the imported key")
    import_parser.add_argument("--key-tags", help="Comma-separated list of tags")
    import_parser.add_argument(
        "--prompt-key-password",
        action="store_true",
        help="Use a separate password for the key",
    )
    import_parser.add_argument("--key-password-file", help="File containing the key password")

    # Export key
    export_parser = subparsers.add_parser(
        "export-key", help="Not implemented (use export-qr or the Python API)"
    )
    export_parser.add_argument("key_id", help="The key ID to export")
    export_parser.add_argument("output_file", help="Path to save the key")
    export_parser.add_argument(
        "--public-only", action="store_true", help="Export only the public key"
    )
    export_parser.add_argument("--key-password-file", help="File containing the key password")

    # Export key to QR code
    export_qr_parser = subparsers.add_parser("export-qr", help="Export a key as QR code(s)")
    export_qr_parser.add_argument("key_id", help="The key ID to export")
    export_qr_parser.add_argument("output_path", help="Path to save QR image(s)")
    export_qr_parser.add_argument(
        "--public-only", action="store_true", help="Export only the public key"
    )
    export_qr_parser.add_argument(
        "--include-private",
        action="store_true",
        help="Export the private key as well (the default of this release line when --public-only is not given; release 1.5 requires it). The image then holds the private key "
        "compressed but NOT encrypted: whoever sees or copies it has the key. The image "
        "file is created readable by its owner only and never over an existing file.",
    )
    export_qr_parser.add_argument(
        "--multi-qr", action="store_true", help="Allow multi-QR for large keys"
    )
    export_qr_parser.add_argument("--key-password-file", help="File containing the key password")
    export_qr_parser.add_argument(
        "--compression",
        action="store_true",
        default=True,
        help="Compress key data (default: enabled)",
    )

    # Import key from QR code
    import_qr_parser = subparsers.add_parser("import-qr", help="Import a key from QR code(s)")
    import_qr_parser.add_argument("qr_images", nargs="+", help="Path(s) to QR image file(s)")
    import_qr_parser.add_argument("--key-description", help="Description for the imported key")
    import_qr_parser.add_argument("--key-tags", help="Comma-separated list of tags")
    import_qr_parser.add_argument(
        "--prompt-key-password",
        action="store_true",
        help="Use a separate password for the key",
    )
    import_qr_parser.add_argument("--key-password-file", help="File containing the key password")

    # Create portable USB drive
    create_usb_parser = subparsers.add_parser(
        "create-usb", help="Create encrypted portable USB drive"
    )
    create_usb_parser.add_argument("usb_path", help="Path to USB drive (e.g., /dev/sdb1, E:\\)")
    create_usb_parser.add_argument("--password", help="Master password for USB encryption")
    create_usb_parser.add_argument("--password-file", help="File containing the master password")
    create_usb_parser.add_argument(
        "--executable", help="Path to OpenSSL Encrypt executable to include"
    )
    create_usb_parser.add_argument("--include-keystore", help="Path to keystore file to include")
    create_usb_parser.add_argument(
        "--security-profile",
        choices=["standard", "high-security", "paranoid"],
        default="standard",
        help="Security profile for USB encryption (default: standard)",
    )
    create_usb_parser.add_argument(
        "--enable-logs", action="store_true", help="Enable logging on USB drive"
    )

    # Add hash chaining arguments to create-usb
    _add_hash_arguments_to_parser(create_usb_parser)

    # Verify USB drive integrity
    verify_usb_parser = subparsers.add_parser("verify-usb", help="Verify USB drive integrity")
    verify_usb_parser.add_argument("usb_path", help="Path to USB drive to verify")
    verify_usb_parser.add_argument("--password", help="Master password for verification")
    verify_usb_parser.add_argument("--password-file", help="File containing the master password")

    # Add hash chaining arguments to verify-usb
    _add_hash_arguments_to_parser(verify_usb_parser)

    # Parse arguments
    args = parser.parse_args()

    if args.command in UNIMPLEMENTED_COMMANDS:
        # a usage error (exit 2), not a run that looks like it failed half-way
        parser.error(
            f"{args.command} is not implemented in the command-line tool; "
            + UNIMPLEMENTED_COMMANDS[args.command]
        )

    # Get keystore password
    keystore_password = None
    if args.keystore_password:
        keystore_password = args.keystore_password
    elif args.keystore_password_file:
        from .crypt_utils import PasswordFileUnreadable, keystore_password_file_text

        try:
            keystore_password = keystore_password_file_text(args.keystore_password_file)
        except PasswordFileUnreadable as error:
            # path and operating-system reason only, never bytes of the file
            eprint(f"Error: {error}")
            return 1

    # Execute command
    try:
        if args.command == "create":
            # Determine security level
            security_level = KeystoreSecurityLevel.STANDARD
            if args.keystore_high_security:
                security_level = KeystoreSecurityLevel.HIGH
            elif args.keystore_paranoid:
                security_level = KeystoreSecurityLevel.PARANOID

            # Check if keystore exists
            if os.path.exists(args.keystore) and not args.force:
                eprint(f"Keystore already exists at {args.keystore}. Use --force to overwrite.")
                return 1

            # Prompt for password if not provided
            if not keystore_password:
                keystore_password = getpass.getpass("Enter keystore password: ")
                confirm = getpass.getpass("Confirm password: ")
                if keystore_password != confirm:
                    eprint("Passwords do not match")
                    return 1

            if _new_password_refused(args, keystore_password, "Keystore password"):
                return 1

            # Create keystore
            keystore = PQCKeystore(args.keystore)
            keystore.create_keystore(keystore_password, security_level)

            if not args.quiet:
                eprint(f"Keystore created successfully at {args.keystore}")
                eprint(f"Security level: {security_level.value}")

        elif args.command == "add-key":
            return handle_add_key_command(args, keystore_password)

        elif args.command == "list-keys":
            # Prompt for password if not provided
            if not keystore_password:
                keystore_password = getpass.getpass("Enter keystore password: ")

            # Load keystore
            keystore = PQCKeystore(args.keystore)
            keystore.load_keystore(keystore_password)

            # List keys
            keys = keystore.list_keys()

            if args.json:
                import json

                # the document goes to stdout (gitlab#404); notes stay on stderr
                print(json.dumps(keys, indent=2))
            else:
                if not keys:
                    eprint("No keys in keystore")
                else:
                    eprint(f"Keys in {args.keystore}:")
                    # gitlab#363: every value below is read from the keystore
                    # file (possibly one handed over on a foreign drive), so it
                    # is escaped before it reaches the terminal.
                    for key in keys:
                        tags = ", ".join(str(tag) for tag in key.get("tags", []))
                        eprint(f"ID: {_shown(key['key_id'])}")
                        eprint(f"  Algorithm: {_shown(key.get('algorithm', 'unknown'))}")
                        eprint(f"  Created: {_shown(key.get('created', 'unknown'))}")
                        eprint(f"  Description: {_shown(key.get('description', ''))}")
                        eprint(f"  Tags: {_shown(tags)}")
                        eprint(
                            f"  Uses master password: {_shown(key.get('use_master_password', True))}"
                        )
                        eprint()

        elif args.command == "remove-key":
            # Prompt for password if not provided
            if not keystore_password:
                keystore_password = getpass.getpass("Enter keystore password: ")

            # Load keystore
            keystore = PQCKeystore(args.keystore)
            keystore.load_keystore(keystore_password)

            # Remove key
            if keystore.remove_key(args.key_id):
                keystore.save_keystore()
                if not args.quiet:
                    eprint(f"Key {args.key_id} removed from keystore")
            else:
                eprint(f"Key {args.key_id} not found in keystore")
                return 1

        elif args.command == "set-default":
            # Prompt for password if not provided
            if not keystore_password:
                keystore_password = getpass.getpass("Enter keystore password: ")

            # Load keystore
            keystore = PQCKeystore(args.keystore)
            keystore.load_keystore(keystore_password)

            # Set default key
            keystore.set_default_key(args.key_id)

            if not args.quiet:
                # Get key info to show algorithm
                keys = keystore.list_keys()
                key_info = next((k for k in keys if k["key_id"] == args.key_id), None)
                if key_info:
                    algorithm = key_info.get("algorithm", "unknown")
                    eprint(f"Key {args.key_id} set as default for algorithm {_shown(algorithm)}")
                else:
                    eprint(f"Key {args.key_id} set as default")

        elif args.command == "change-master-password":
            # Prompt for passwords
            if not keystore_password:
                keystore_password = getpass.getpass("Enter current keystore password: ")

            new_password = getpass.getpass("Enter new keystore password: ")
            confirm = getpass.getpass("Confirm new password: ")

            if new_password != confirm:
                eprint("New passwords do not match")
                return 1

            if _new_password_refused(args, new_password, "New keystore password"):
                return 1

            # Load keystore
            keystore = PQCKeystore(args.keystore)

            # Change password
            keystore.change_master_password(keystore_password, new_password)

            if not args.quiet:
                eprint("Keystore password changed successfully")

        elif args.command == "change-key-password":
            # Determine how to handle the key
            if args.convert_key_to_master and args.convert_key_to_separate:
                eprint("Cannot specify both --convert-key-to-master and --convert-key-to-separate")
                return 1

            use_master_password = None
            if args.convert_key_to_master:
                use_master_password = True
            elif args.convert_key_to_separate:
                use_master_password = False
                eprint(
                    "Warning: the encrypt and decrypt commands cannot supply a separate key "
                    "password yet. A key converted this way is not picked for encryption and "
                    "cannot be used with --key-id, and files that already use it cannot be "
                    "decrypted with this keystore until the key is converted back "
                    "(--convert-key-to-master)."
                )

            # Prompt for keystore password
            if not keystore_password:
                keystore_password = getpass.getpass("Enter keystore password: ")

            # Load keystore
            keystore = PQCKeystore(args.keystore)
            keystore.load_keystore(keystore_password)

            # Get key info to determine if it uses master password
            keys = keystore.list_keys()
            key_info = next((k for k in keys if k["key_id"] == args.key_id), None)

            if not key_info:
                eprint(f"Key {args.key_id} not found in keystore")
                return 1

            current_uses_master = key_info.get("use_master_password", True)

            # Get old key password if needed
            old_password = None
            if not current_uses_master:
                if args.key_password_file:
                    try:
                        old_password = password_file_text(args.key_password_file, "key password")
                    except PasswordFileUnreadable as error:
                        # path and operating-system reason only, never file bytes
                        eprint(f"Error: {error}")
                        return 1
                else:
                    old_password = getpass.getpass("Enter current key password: ")

            # Get new key password if needed
            new_password = None
            new_uses_master = (
                use_master_password if use_master_password is not None else current_uses_master
            )

            if not new_uses_master:
                new_password = getpass.getpass("Enter new key password: ")
                confirm = getpass.getpass("Confirm new key password: ")

                if new_password != confirm:
                    eprint("New passwords do not match")
                    return 1

                if _new_password_refused(args, new_password, "New key password"):
                    return 1

            # Change key password
            keystore.change_key_password(
                args.key_id, old_password, new_password, use_master_password
            )

            if not args.quiet:
                if new_uses_master:
                    eprint(f"Key {args.key_id} now uses the master password")
                else:
                    eprint(f"Key {args.key_id} password changed successfully")

        elif args.command == "info":
            # Prompt for password if not provided
            if not keystore_password:
                keystore_password = getpass.getpass("Enter keystore password: ")

            # Load keystore
            keystore = PQCKeystore(args.keystore)
            keystore.load_keystore(keystore_password)

            # Get keystore info
            data = keystore.keystore_data

            # Print info
            eprint(f"Keystore: {args.keystore}")
            # gitlab#363: values read from the keystore file are escaped
            eprint(f"Version: {_shown(data.get('version', 'unknown'))}")
            eprint(f"Created: {_shown(data.get('created', 'unknown'))}")
            eprint(f"Last modified: {_shown(data.get('last_modified', 'unknown'))}")
            eprint(f"Security level: {_shown(data.get('security_level', 'standard'))}")

            # Count keys by algorithm
            keys = keystore.list_keys()
            algorithms = {}
            for key in keys:
                algo = key.get("algorithm", "unknown")
                algorithms[algo] = algorithms.get(algo, 0) + 1

            eprint(f"Keys: {len(keys)}")
            for algo, count in algorithms.items():
                eprint(f"  {_shown(algo)}: {count}")

            # Show default keys
            defaults = data.get("defaults", {})
            if defaults:
                eprint("Default keys:")
                for algo, key_id in defaults.items():
                    eprint(f"  {_shown(algo)}: {_shown(key_id)}")

        elif args.command == "migrate":
            # Explicit opt-in upgrade of a legacy/unauthenticated keystore.
            if not keystore_password:
                keystore_password = getpass.getpass("Enter keystore password: ")

            eprint(
                "WARNING: a legacy v1 keystore cannot be cryptographically "
                "authenticated. Only migrate a file whose origin you trust and "
                "which you have confirmed is untampered."
            )
            keystore = PQCKeystore(args.keystore)
            keystore.migrate_legacy_keystore(keystore_password)
            keystore.close()
            eprint(f"Keystore '{args.keystore}' is now in the authenticated v2 format.")

        elif args.command == "export-qr":
            # Export key as QR code(s)
            return handle_export_qr_command(args, keystore_password)

        elif args.command == "import-qr":
            # Import key from QR code(s)
            return handle_import_qr_command(args, keystore_password)

        elif args.command == "create-usb":
            # Create portable USB drive
            return handle_create_usb_command(args)

        elif args.command == "verify-usb":
            # Verify USB drive integrity
            return handle_verify_usb_command(args)

        else:
            parser.print_help()
            return 1

    except KeystorePasswordError:
        eprint("Incorrect keystore password")
        return 1
    except KeyNotFoundError as e:
        eprint(str(e))
        return 1
    except KeystoreError as e:
        eprint(f"Keystore error: {sanitize_for_display(str(e))}")
        return 1
    except Exception as e:
        eprint(f"Error: {sanitize_for_display(str(e))}")
        return 1

    return 0


#: Key types ``add-key`` generates: the ones a keystore key is used for.
ADD_KEY_ALGORITHMS = ("ml-kem-512", "ml-kem-768", "ml-kem-1024")


#: Limits of the keystore format for a key's description and tags
#: (keystore_schema.json); a value beyond them would be refused at the save.
KEY_DESCRIPTION_MAX = 256
KEY_TAGS_MAX = 20
KEY_TAG_LENGTH_MAX = 32
_KEY_TAG_CHARACTERS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")


def _key_description_arg(text: str) -> str:
    """Parse ``--key-description`` of ``add-key``.

    Raises:
        argparse.ArgumentTypeError: Longer than the keystore format allows.
    """
    if len(text) > KEY_DESCRIPTION_MAX:
        raise argparse.ArgumentTypeError(
            f"a key description holds at most {KEY_DESCRIPTION_MAX} characters"
        )
    return text


def _key_tags_arg(text: str) -> str:
    """Parse ``--key-tags`` of ``add-key`` (the comma-separated list is returned as typed).

    Raises:
        argparse.ArgumentTypeError: Too many tags, or a tag the keystore
            format does not allow.
    """
    tags = [tag.strip() for tag in text.split(",") if tag.strip()]
    if len(tags) > KEY_TAGS_MAX:
        raise argparse.ArgumentTypeError(f"at most {KEY_TAGS_MAX} tags")
    for tag in tags:
        if len(tag) > KEY_TAG_LENGTH_MAX or not set(tag) <= _KEY_TAG_CHARACTERS:
            raise argparse.ArgumentTypeError(
                f"a tag holds letters, digits, '_' and '-' only, at most "
                f"{KEY_TAG_LENGTH_MAX} characters"
            )
    return text


def _add_key_algorithm(text: str) -> str:
    """Parse the algorithm argument of ``add-key``.

    Args:
        text: The name as typed; case and a ``-hybrid`` suffix are ignored.

    Returns:
        The name under which the key is stored.

    Raises:
        argparse.ArgumentTypeError: Not a key type the keystore generates.
    """
    name = str(text).strip().lower()
    if name.endswith("-hybrid"):
        name = name[: -len("-hybrid")]
    if name not in ADD_KEY_ALGORITHMS:
        raise argparse.ArgumentTypeError(
            "unsupported key type; choose one of: " + ", ".join(ADD_KEY_ALGORITHMS)
        )
    return name


def handle_add_key_command(args, keystore_password) -> int:
    """Generate a key pair and store it in an existing keystore (gitlab#404).

    The key ID (generated, never chosen: files name their key by it) is the
    only thing written to stdout. The private key is sealed under the
    keystore password and never printed. A key with a password of its own is
    not offered: the encrypt and decrypt commands have no way to supply one.

    Args:
        args: The parsed ``add-key`` command line.
        keystore_password: The keystore password if one was given, else None.

    Returns:
        The exit code.
    """
    if not os.path.exists(args.keystore):
        eprint(
            f"Keystore not found at {sanitize_for_display(str(args.keystore))}; "
            "create it first with the 'create' command"
        )
        return 1

    if not keystore_password:
        keystore_password = getpass.getpass("Enter keystore password: ")

    tags = [tag.strip() for tag in (args.key_tags or "").split(",") if tag.strip()]

    from .pqc import PQCipher

    # one writer at a time from the load to the save (gitlab#382)
    with keystore_write_lock(args.keystore):
        keystore = PQCKeystore(args.keystore)
        try:
            keystore.load_keystore(keystore_password)
            public_key, private_key = PQCipher(args.algorithm, quiet=True).generate_keypair()
            try:
                key_id = keystore.add_key(
                    algorithm=args.algorithm,
                    public_key=public_key,
                    private_key=private_key,
                    description=args.key_description or "",
                    tags=tags,
                    use_master_password=True,
                )
                keystore.save_keystore()
            finally:
                # wipes a mutable buffer; an immutable one is only dropped
                secure_memzero(private_key)
                del private_key
        finally:
            keystore.close()

    print(key_id)
    if not args.quiet:
        eprint(f"Added a new {args.algorithm} key to {sanitize_for_display(str(args.keystore))}")
        eprint(
            "Encryptions with this key type and keystore use the newest key; "
            "--key-id names a specific one."
        )
    return 0


#: gitlab#417: whether ``export-qr`` needs ``--include-private`` to put the
#: private key into the image. The 1.5 line refuses an export that names
#: neither ``--public-only`` nor ``--include-private``; the 1.4 line keeps the
#: command line of release 1.4.9 (private key by default) and says so.
QR_PRIVATE_EXPORT_NEEDS_OPTION = False


class _QrTargetRefused(Exception):
    """An ``export-qr`` image path that must not be written (gitlab#417)."""


def _qr_image_paths(output_path: str, count: Optional[int]) -> List[str]:
    """The file names ``export-qr`` writes.

    Args:
        output_path: The path given on the command line.
        count: Number of parts of a multi-part export, ``None`` for one image.

    Returns:
        List[str]: One path per image, in order.
    """
    if count is None:
        return [output_path]
    base_path = os.path.splitext(output_path)[0]
    return [f"{base_path}_part_{number:02d}.png" for number in range(1, count + 1)]


def _refuse_existing_qr_target(path: str) -> None:
    """Refuse an image path that already names something (gitlab#417).

    The image is created exclusively, so this is only the early, readable
    answer: nothing is exported for a path that will be refused anyway.

    Args:
        path: The image path.

    Raises:
        _QrTargetRefused: If the name exists (as a file, a link or anything else).
    """
    if os.path.lexists(path):
        raise _QrTargetRefused(
            f"'{sanitize_for_display(str(path))}' already exists. A key image is never "
            "written over an existing file or through a link: remove it or give another path."
        )


def _write_qr_image(image, path: str, private: bool) -> None:
    """Write one QR image to a file this call creates (gitlab#417).

    The image library opened the path like any file: with the mode the umask
    leaves (world-readable as a rule), through a link at that name and over an
    existing file. The image of a private export holds the private key
    unencrypted. The file is now created exclusively and without following a
    link, owner-only for a private export, and the image is written to that
    descriptor. A failed write removes the file again.

    Args:
        image: The PIL image.
        path: The image path.
        private: Whether the image holds a private key (owner-only file).

    Raises:
        _QrTargetRefused: If the path exists or cannot be created safely.
        OSError: If writing fails.
    """
    from .file_permissions import PermissionLevel, create_secure_file

    level = PermissionLevel.OWNER_ONLY if private else PermissionLevel.OWNER_WRITE_PUBLIC_READ
    try:
        descriptor = create_secure_file(path, level, exclusive=True)
    except FileExistsError:
        raise _QrTargetRefused(
            f"'{sanitize_for_display(str(path))}' already exists. A key image is never "
            "written over an existing file or through a link: remove it or give another path."
        ) from None
    except OSError as error:
        raise _QrTargetRefused(
            f"'{sanitize_for_display(str(path))}' cannot be created: "
            f"{sanitize_for_display(str(error.strerror or error))}"
        ) from None
    try:
        with os.fdopen(descriptor, "wb") as handle:
            image.save(handle, format="PNG")
            handle.flush()
            try:
                os.fsync(handle.fileno())
            except OSError:
                pass  # not every file system syncs; the content is written
    except BaseException:
        try:
            os.unlink(path)  # created by this call (exclusive create)
        except OSError:
            pass
        raise


def handle_export_qr_command(args, keystore_password):
    """Handle export-qr command"""
    if not QR_AVAILABLE:
        eprint("QR code functionality not available.")
        eprint("Install required dependencies: pip install qrcode[pil] pyzbar")
        return 1

    # gitlab#417: the private key goes into the image only by an explicit choice
    public_only = bool(getattr(args, "public_only", False))
    include_private = bool(getattr(args, "include_private", False))
    if public_only and include_private:
        eprint("Error: --public-only and --include-private contradict each other.")
        return 1
    if not public_only and not include_private:
        if QR_PRIVATE_EXPORT_NEEDS_OPTION:
            eprint(
                "Error: say what to export: --public-only for the public key, or "
                "--include-private for the private key as well. An image with the private "
                "key holds it NOT encrypted."
            )
            return 1
        include_private = True
        # not gated on --quiet: the image is a copy of the private key
        eprint(
            "WARNING: no --public-only given: the private key is exported as well. The image "
            "holds it compressed but NOT encrypted - whoever sees or copies the image has "
            "the key. Release 1.5 requires --include-private for this; give it (or "
            "--public-only) to say what you mean."
        )
    elif include_private:
        # not gated on --quiet either
        eprint(
            "WARNING: the image will hold the private key compressed but NOT encrypted - "
            "whoever sees or copies the image has the key."
        )

    written: List[str] = []
    try:
        # A single image goes to the given path; refuse it before the keystore
        # is opened and the key decrypted (the parts of a multi-part export
        # are only known once the key is encoded, and are checked then).
        if not getattr(args, "multi_qr", False):
            _refuse_existing_qr_target(args.output_path)

        # Prompt for password if not provided
        if not keystore_password:
            keystore_password = getpass.getpass("Enter keystore password: ")

        # Load keystore
        keystore = PQCKeystore(args.keystore)
        keystore.load_keystore(keystore_password)

        # Get key password if needed
        key_password = None
        if args.key_password_file:
            key_password = password_file_text(args.key_password_file, "key password")

        # Export key data
        eprint(f"Exporting key '{sanitize_for_display(str(args.key_id))[:120]}' to QR code...")
        key_data = keystore.export_key(args.key_id, key_password, include_private)

        # Serialize key data to bytes (JSON format)
        import json

        key_json = json.dumps(key_data, separators=(",", ":")).encode("utf-8")

        # Determine QR format
        qr_format = QRKeyFormat.V1_MULTI if args.multi_qr else QRKeyFormat.V1_SINGLE

        # Create QR code(s)
        qr_dist = QRKeyDistribution()
        qr_images = qr_dist.create_key_qr(key_json, args.key_id, qr_format, args.compression)

        # Save QR image(s)
        if isinstance(qr_images, list):
            # Multi-QR: save with part numbers
            paths = _qr_image_paths(args.output_path, len(qr_images))
            for part_path in paths:
                _refuse_existing_qr_target(part_path)
            for i, (img, part_path) in enumerate(zip(qr_images, paths), 1):
                _write_qr_image(img, part_path, include_private)
                written.append(part_path)
                eprint(
                    f"Saved QR part {i}/{len(qr_images)}: {sanitize_for_display(str(part_path))}"
                )
            eprint(f"Key exported to {len(qr_images)} QR codes")
        else:
            # Single QR: save directly
            _write_qr_image(qr_images, args.output_path, include_private)
            written.append(args.output_path)
            eprint(f"Key exported to QR code: {sanitize_for_display(str(args.output_path))}")

        key_type = "public+private" if include_private else "public only"
        eprint(
            f"Successfully exported {key_type} key "
            f"'{sanitize_for_display(str(args.key_id))[:120]}' to QR code(s)"
        )
        written = []  # complete: nothing to take back
        return 0

    except _QrTargetRefused as e:
        eprint(f"QR export refused: {e}")
        return 1
    except QRKeyError as e:
        eprint(f"QR export error: {sanitize_for_display(str(e))}")
        return 1
    except Exception as e:
        eprint(f"Export failed: {sanitize_for_display(str(e))}")
        return 1
    finally:
        # parts of an export that did not complete: each was created by this run
        for leftover in written:
            try:
                os.unlink(leftover)
            except OSError:
                pass


def handle_import_qr_command(args, keystore_password):
    """Handle import-qr command"""
    if not QR_AVAILABLE:
        eprint("QR code functionality not available.")
        eprint("Install required dependencies: pip install qrcode[pil] pyzbar")
        return 1

    try:
        # Prompt for password if not provided
        if not keystore_password:
            keystore_password = getpass.getpass("Enter keystore password: ")

        # Load keystore
        keystore = PQCKeystore(args.keystore)
        keystore.load_keystore(keystore_password)

        # Read key from QR code(s)
        eprint(f"Reading key from {len(args.qr_images)} QR image(s)...")
        qr_dist = QRKeyDistribution()

        # Handle single vs multiple QR images
        if len(args.qr_images) == 1:
            qr_input = args.qr_images[0]
        else:
            qr_input = args.qr_images

        key_data_bytes, original_key_name = qr_dist.read_key_qr(qr_input)

        # Deserialize key data from JSON
        import json

        key_data = json.loads(key_data_bytes.decode("utf-8"))

        # Get key password if needed
        key_password = None
        if args.prompt_key_password:
            key_password = getpass.getpass(
                f"Enter password for key '{sanitize_for_display(str(original_key_name))[:120]}': "
            )
        elif args.key_password_file:
            key_password = password_file_text(args.key_password_file, "key password")

        # Parse tags
        tags = []
        if args.key_tags:
            tags = [tag.strip() for tag in args.key_tags.split(",")]

        # Import the key
        # Note: This would need to be implemented in the keystore
        eprint(
            f"Importing key '{sanitize_for_display(str(original_key_name))[:120]}' from QR code..."
        )

        # For now, show what we would import
        eprint(f"Key name: {sanitize_for_display(str(original_key_name))[:120]}")
        eprint(f"Key data size: {len(key_data_bytes)} bytes")
        eprint(f"Description: {args.key_description or 'Imported from QR code'}")
        eprint(f"Tags: {tags}")

        # This would need actual keystore.import_key_data() method
        eprint("Note: Key import from QR codes requires keystore API enhancement")
        eprint("Key data successfully read and validated from QR code(s)")
        return 0

    except QRKeyError as e:
        eprint(f"QR import error: {sanitize_for_display(str(e))}")
        return 1
    except Exception as e:
        eprint(f"Import failed: {sanitize_for_display(str(e))}")
        return 1


def _add_hash_arguments_to_parser(parser):
    """Add hash chaining arguments to a parser (same as main CLI)"""
    # Hash Options group
    hash_group = parser.add_argument_group(
        "Hash Options", "Configure hashing algorithms for key derivation"
    )

    # SHA family arguments
    hash_group.add_argument(
        "--sha512-rounds", type=int, default=0, help="Number of SHA-512 iterations"
    )
    hash_group.add_argument(
        "--sha384-rounds", type=int, default=0, help="Number of SHA-384 iterations"
    )
    hash_group.add_argument(
        "--sha256-rounds", type=int, default=0, help="Number of SHA-256 iterations"
    )
    hash_group.add_argument(
        "--sha224-rounds", type=int, default=0, help="Number of SHA-224 iterations"
    )
    hash_group.add_argument(
        "--sha3-256-rounds", type=int, default=0, help="Number of SHA3-256 iterations"
    )
    hash_group.add_argument(
        "--sha3-512-rounds", type=int, default=0, help="Number of SHA3-512 iterations"
    )
    hash_group.add_argument(
        "--sha3-384-rounds", type=int, default=0, help="Number of SHA3-384 iterations"
    )
    hash_group.add_argument(
        "--sha3-224-rounds", type=int, default=0, help="Number of SHA3-224 iterations"
    )
    hash_group.add_argument(
        "--blake2b-rounds", type=int, default=0, help="Number of BLAKE2b iterations"
    )
    hash_group.add_argument(
        "--blake3-rounds", type=int, default=0, help="Number of BLAKE3 iterations"
    )
    hash_group.add_argument(
        "--shake256-rounds", type=int, default=0, help="Number of SHAKE-256 iterations"
    )
    hash_group.add_argument(
        "--shake128-rounds", type=int, default=0, help="Number of SHAKE-128 iterations"
    )
    hash_group.add_argument(
        "--whirlpool-rounds", type=int, default=0, help="Number of Whirlpool iterations"
    )
    hash_group.add_argument(
        "--pbkdf2-iterations", type=int, default=0, help="Number of PBKDF2 iterations"
    )

    # Scrypt group
    scrypt_group = parser.add_argument_group(
        "Scrypt Options", "Configure Scrypt memory-hard function"
    )
    scrypt_group.add_argument(
        "--enable-scrypt", action="store_true", help="Use Scrypt password hashing"
    )
    scrypt_group.add_argument(
        "--scrypt-rounds",
        type=int,
        default=0,
        help="Scrypt rounds: 0 or 1 (the stage runs once; values above 1 are refused, raise the cost parameters instead)",
    )
    scrypt_group.add_argument(
        "--scrypt-n", type=int, default=16384, help="Scrypt CPU/memory cost parameter"
    )
    scrypt_group.add_argument("--scrypt-r", type=int, default=8, help="Scrypt block size parameter")
    scrypt_group.add_argument(
        "--scrypt-p", type=int, default=1, help="Scrypt parallelization parameter"
    )

    # Argon2 group
    argon2_group = parser.add_argument_group(
        "Argon2 Options", "Configure Argon2 memory-hard function"
    )
    argon2_group.add_argument(
        "--enable-argon2", action="store_true", help="Use Argon2 password hashing"
    )
    argon2_group.add_argument("--argon2-rounds", type=int, default=0, help="Argon2 iterations")
    argon2_group.add_argument(
        "--argon2-time", type=int, default=3, help="Argon2 time cost parameter"
    )
    argon2_group.add_argument(
        "--argon2-memory", type=int, default=65536, help="Argon2 memory cost in KB"
    )
    argon2_group.add_argument(
        "--argon2-parallelism", type=int, default=4, help="Argon2 parallelism factor"
    )
    argon2_group.add_argument(
        "--argon2-hash-len", type=int, default=32, help="Argon2 hash length in bytes"
    )

    # Balloon group
    balloon_group = parser.add_argument_group("Balloon Hashing Options")
    balloon_group.add_argument(
        "--enable-balloon", action="store_true", help="Enable Balloon Hashing KDF"
    )
    balloon_group.add_argument(
        "--balloon-rounds",
        type=int,
        default=0,
        help="Balloon rounds: 0 or 1 (the stage runs once; values above 1 are refused, raise the cost parameters instead)",
    )
    balloon_group.add_argument("--balloon-time-cost", type=int, default=4, help="Balloon time cost")
    balloon_group.add_argument(
        "--balloon-space-cost", type=int, default=16, help="Balloon space cost"
    )
    balloon_group.add_argument(
        "--balloon-parallelism", type=int, default=1, help="Balloon parallelism"
    )

    # HKDF group
    hkdf_group = parser.add_argument_group("HKDF Options")
    hkdf_group.add_argument("--enable-hkdf", action="store_true", help="Enable HKDF key derivation")
    hkdf_group.add_argument(
        "--hkdf-rounds",
        type=int,
        default=0,
        help="HKDF rounds: 0 or 1 (the stage runs once; values above 1 are refused, raise the cost parameters instead)",
    )
    hkdf_group.add_argument(
        "--hkdf-algorithm",
        default="sha256",
        help="HKDF hash algorithm (sha256; another hash is refused, it would not be used)",
    )
    hkdf_group.add_argument("--hkdf-info", default="", help="HKDF info parameter")


def _build_hash_config_from_args(args):
    """Build hash configuration from CLI arguments (same format as main CLI)"""
    # Build hash configuration similar to main CLI
    hash_config = {
        "sha512": getattr(args, "sha512_rounds", 0),
        "sha384": getattr(args, "sha384_rounds", 0),
        "sha256": getattr(args, "sha256_rounds", 0),
        "sha224": getattr(args, "sha224_rounds", 0),
        "sha3_256": getattr(args, "sha3_256_rounds", 0),
        "sha3_384": getattr(args, "sha3_384_rounds", 0),
        "sha3_512": getattr(args, "sha3_512_rounds", 0),
        "sha3_224": getattr(args, "sha3_224_rounds", 0),
        "blake2b": getattr(args, "blake2b_rounds", 0),
        "blake3": getattr(args, "blake3_rounds", 0),
        "shake256": getattr(args, "shake256_rounds", 0),
        "shake128": getattr(args, "shake128_rounds", 0),
        "whirlpool": getattr(args, "whirlpool_rounds", 0),
        "scrypt": {
            "enabled": getattr(args, "enable_scrypt", False),
            "n": getattr(args, "scrypt_n", 16384),
            "r": getattr(args, "scrypt_r", 8),
            "p": getattr(args, "scrypt_p", 1),
            "rounds": getattr(args, "scrypt_rounds", 0),
        },
        "argon2": {
            "enabled": getattr(args, "enable_argon2", False),
            "time_cost": getattr(args, "argon2_time", 3),
            "memory_cost": getattr(args, "argon2_memory", 65536),
            "parallelism": getattr(args, "argon2_parallelism", 4),
            "hash_len": getattr(args, "argon2_hash_len", 32),
            "type": 2,  # Default to argon2id
            "rounds": getattr(args, "argon2_rounds", 0),
        },
        "balloon": {
            "enabled": getattr(args, "enable_balloon", False),
            "time_cost": getattr(args, "balloon_time_cost", 4),
            "space_cost": getattr(args, "balloon_space_cost", 16),
            "parallelism": getattr(args, "balloon_parallelism", 1),
            "rounds": getattr(args, "balloon_rounds", 0),
        },
        "hkdf": {
            "enabled": getattr(args, "enable_hkdf", False),
            "rounds": getattr(args, "hkdf_rounds", 0),
            "algorithm": getattr(args, "hkdf_algorithm", "sha256"),
            "info": getattr(args, "hkdf_info", ""),
        },
        "pbkdf2_iterations": getattr(args, "pbkdf2_iterations", 0),
    }

    # Return None if all values are default (no hash chaining requested)
    if all(
        v == 0 or (isinstance(v, dict) and not v.get("enabled", False))
        for v in hash_config.values()
    ):
        return None

    return hash_config


def _new_password_refused(args, password, what: str) -> bool:
    """Whether a new keystore / key / USB password must be refused (gitlab#351).

    Args:
        args: The parsed ``keystore`` command line.
        password: The new password.
        what: Name used in messages.

    Returns:
        True when the command must stop (the reason is already printed).
    """
    from .password_policy import check_additional_new_password

    return not check_additional_new_password(
        password,
        what,
        force=bool(getattr(args, "force_password", False)),
        quiet=bool(getattr(args, "quiet", False)),
        args=args,
    )


def handle_create_usb_command(args):
    """Handle create-usb command"""
    if not USB_AVAILABLE:
        eprint("USB functionality not available.")
        eprint("Install required dependencies: pip install cryptography")
        return 1

    try:
        # Get USB password
        usb_password = None
        if args.password:
            usb_password = args.password
        elif args.password_file:
            usb_password = password_file_text(args.password_file, "USB password")
        else:
            usb_password = getpass.getpass("Enter master password for USB encryption: ")

        if not usb_password:
            eprint("USB master password is required")
            return 1

        if _new_password_refused(args, usb_password, "USB master password"):
            return 1

        eprint(f"Creating portable USB drive at: {args.usb_path}")
        eprint(f"Security profile: {args.security_profile}")

        # Build hash configuration from CLI arguments
        hash_config = _build_hash_config_from_args(args)
        if hash_config:
            # gitlab#337: the drive's manifest is written on the independent-
            # XOR derivation, which runs scrypt / balloon / hkdf once; refuse a
            # rounds value above 1 here, with its reason, before any work.
            from .crypt_core import LATEST_STABLE_FORMAT_VERSION, _reject_unapplied_kdf_parameters

            try:
                _reject_unapplied_kdf_parameters(hash_config, LATEST_STABLE_FORMAT_VERSION, None)
            except ValueError as exc:
                eprint(f"Error: {exc}")
                return 1
            eprint("Using custom hash chaining configuration")
        else:
            # gitlab#419: without a hash option this tool passed no
            # configuration at all, so the drive key came from the
            # PBKDF2-HMAC-SHA256 fallback at 100 000 iterations, while the
            # main CLI records default_usb_hash_config() since gitlab#205.
            # The configuration is stored on the drive and read back by
            # verify-usb and by the drive's own script, so a new drive
            # carries its parameters; existing drives are not affected.
            from .portable_media.usb_creator import default_usb_hash_config

            hash_config = default_usb_hash_config()
            eprint(
                "Using the default key derivation for a new drive: "
                + ", ".join(f"{name} x {rounds}" for name, rounds in sorted(hash_config.items()))
                + " rounds (give hash or KDF options to choose another one)"
            )

        # Prepare options
        options = {
            "security_profile": args.security_profile,
            "executable_path": args.executable,
            "keystore_path": args.include_keystore,
            "include_logs": args.enable_logs,
        }

        # Remove None values
        options = {k: v for k, v in options.items() if v is not None}

        # Create USB drive with hash configuration
        result = create_portable_usb(
            args.usb_path, usb_password, hash_config=hash_config, **options
        )

        if result["success"]:
            eprint("✅ Portable USB drive created successfully!")
            eprint(f"   Portable root: {result['portable_root']}")
            eprint(f"   Security profile: {result['security_profile']}")

            if result["executable"]["included"]:
                eprint(f"   Executable included: {result['executable']['path']}")
            else:
                eprint(f"   Executable: {result['executable']['note']}")

            if result["keystore"]["included"]:
                eprint(f"   Keystore included: {result['keystore']['path']}")
                eprint(f"   Keystore size: {result['keystore']['original_size']} bytes")
            else:
                eprint("   Keystore: Not included")

            eprint(
                f"   Workspace: {result['workspace']['path']} ({result['workspace']['encryption']})"
            )
            eprint(f"   Auto-run files: {', '.join(result['autorun']['files_created'])}")
            eprint(
                f"   Integrity protection: {result['integrity']['files_verified']} files verified"
            )
            manifest = result.get("manifest") or {}
            if not manifest.get("created"):
                # gitlab#387: never silent - there is no weaker fallback manifest
                eprint(
                    "   ⚠️  Hash manifest NOT created: "
                    + sanitize_for_display(str(manifest.get("error", "unknown error")))
                )

            eprint("\n🔒 Security Notes:")
            # gitlab#263 / gitlab#419: what a drive really protects
            eprint(
                "   - Workspace files are protected only inside the sealed vault: files "
                "left loose in data/ are NOT encrypted until 'python crypt.py seal' is run"
            )
            eprint("   - USB integrity is protected with tamper detection")
            eprint("   - Use the same master password to access the USB")
            eprint("   - Auto-run files enable easy launching on different platforms")

        return 0

    except USBCreationError as e:
        # gitlab#389: the text can embed filesystem error text (drive paths)
        eprint(f"USB creation error: {sanitize_for_display(str(e))}")
        return 1
    except Exception as e:
        eprint(f"USB creation failed: {sanitize_for_display(str(e))}")
        return 1


def handle_verify_usb_command(args):
    """Handle verify-usb command"""
    if not USB_AVAILABLE:
        eprint("USB functionality not available.")
        eprint("Install required dependencies: pip install cryptography")
        return 1

    try:
        # Get USB password
        usb_password = None
        if args.password:
            usb_password = args.password
        elif args.password_file:
            usb_password = password_file_text(args.password_file, "USB password")
        else:
            usb_password = getpass.getpass("Enter master password for USB verification: ")

        if not usb_password:
            eprint("USB master password is required")
            return 1

        eprint(f"Verifying USB drive integrity: {args.usb_path}")

        # Build hash configuration from CLI arguments
        hash_config = _build_hash_config_from_args(args)
        if hash_config:
            eprint("Using custom hash chaining configuration for verification")

        # Verify USB integrity
        result = verify_usb_integrity(args.usb_path, usb_password, hash_config=hash_config)

        eprint("📊 Verification Results:")
        eprint(f"   Overall integrity: {'✅ PASSED' if result['integrity_ok'] else '❌ FAILED'}")
        eprint(f"   Files verified: {result['verified_files']}")
        eprint(f"   Files failed: {result['failed_files']}")
        eprint(f"   Files missing: {result['missing_files']}")
        # gitlab#132 F13: files added to the drive after creation.
        eprint(f"   Files added: {result.get('added_files', 0)}")
        eprint(f"   Original file count: {result['original_file_count']}")

        if result["tampered_files"]:
            eprint("\n⚠️  Tampered files detected:")
            for file_path in result["tampered_files"]:
                eprint(f"      - {file_path}")

        if result["missing_file_list"]:
            eprint("\n⚠️  Missing files:")
            for file_path in result["missing_file_list"]:
                eprint(f"      - {file_path}")

        if result.get("added_file_list"):
            eprint("\n⚠️  Added files detected (not present at creation):")
            for file_path in result["added_file_list"]:
                eprint(f"      - {file_path}")

        if result["integrity_ok"]:
            eprint("\n✅ USB drive integrity verified successfully!")
            eprint(f"   Created: {time.ctime(result['created_at'])}")
            return 0
        else:
            eprint("\n❌ USB drive integrity check FAILED!")
            eprint("   The drive may have been tampered with or corrupted.")
            return 1

    except USBCreationError as e:
        eprint(f"USB verification error: {sanitize_for_display(str(e))}")
        return 1
    except Exception as e:
        eprint(f"USB verification failed: {sanitize_for_display(str(e))}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
