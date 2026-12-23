#!/usr/bin/env python3
"""
Secure File Encryption Tool - Utilities Module

This module provides utility functions for the encryption tool, including
secure file deletion, password generation, and other helper functions.
"""

import argparse
import errno
import glob
import json
import os
import random
import re
import secrets
import signal
import stat
import string
import sys
import time
from typing import Optional


def eprint(*args, **kwargs):
    """Print to stderr. Drop-in replacement for print() for non-data output."""
    kwargs.setdefault("file", sys.stderr)
    print(*args, **kwargs)


# C0 controls, DEL, and the C1 range: ESC (\x1b) starts most terminal escape
# sequences, but C1 CSI (\x9b) is a one-byte introducer on some terminals
# (VTE/xterm decode U+009B from its UTF-8 bytes), so the whole range is
# covered, not just ESC. Backslash is escaped so output stays unambiguous —
# a literal seven-character "a\\x1b[1A" must not render identically to an
# escaped real ESC, or the evidence trail the escaping exists to provide is
# forgeable. The bidi/format controls (LRM/RLM, LRE..RLO/PDF, the isolate
# pair) ARE honoured by VTE and Kitty and can visually reorder text within a
# line — email spoofing, not fingerprint forgery. U+2028/U+2029 were
# considered and excluded: terminals do not line-break on them.
_DISPLAY_UNSAFE_RE = re.compile(r"[\x00-\x1f\x5c\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def sanitize_for_display(value) -> str:
    """Escape terminal control characters in an untrusted value for display.

    Untrusted text (an imported identity's email, a rejected name echoed in
    an error message) printed to the terminal can carry ANSI escape sequences
    that move the cursor and overwrite adjacent lines — e.g. forging the
    ``Fingerprint:`` line that out-of-band verification depends on
    (gitlab#172). Escaping rather than stripping keeps the evidence visible:
    the user sees ``\\x1b[1A`` instead of having their display rewritten.

    This is NOT a secret-redaction chokepoint: the value is printed in full,
    merely escaped. Secrets (passwords, tokens, key material) go through
    debug_secret() in debug_redaction.py — never through this helper.

    The "safe to display" contract assumes a stream that does not raise on
    unencodable code points (CPython's stderr uses errors="backslashreplace",
    which also covers lone surrogates JSON may smuggle in); a consumer
    writing elsewhere must provide the same guarantee.

    Args:
        value: Untrusted value; coerced with str() (error paths pass
            exception objects).

    Returns:
        The value with every C0 control, DEL, C1, backslash, and bidi/format
        control replaced by its backslash escape.
    """
    return _DISPLAY_UNSAFE_RE.sub(lambda m: repr(m.group())[1:-1], str(value))


class PasswordFileUnreadable(Exception):
    """A password file the user named could not be read.

    The message holds the path and the operating system's reason only; it
    never quotes bytes of the file.
    """


def password_file_text(path, what: str = "password", encoding: Optional[str] = None) -> str:
    """Read a password from a file the user named.

    Args:
        path: The file.
        what: Which password it holds, for the message (``"keystore password"``).
        encoding: Text encoding; the locale's when omitted (as before).

    Returns:
        The file's content without surrounding whitespace.

    Raises:
        PasswordFileUnreadable: The file cannot be opened, read or decoded.
            The message never quotes bytes of the file.
    """
    try:
        with open(path, "r", encoding=encoding) as handle:
            return handle.read().strip()
    except (OSError, ValueError) as error:
        # Only the path and the operating system's reason are shown; a
        # decoding error would quote bytes of the file.
        reason = getattr(error, "strerror", None)
        if not reason:
            if isinstance(error, UnicodeError):
                reason = "the content is not valid text"
            elif isinstance(error, ValueError):
                # e.g. a NUL character in the name: nothing was read
                reason = "the path is not usable"
            else:
                reason = "the file cannot be read"
        raise PasswordFileUnreadable(
            f"cannot read the {what} file "
            f"'{sanitize_for_display(str(path))}': {sanitize_for_display(str(reason))}"
        ) from None


def keystore_password_file_text(path, encoding: Optional[str] = None) -> str:
    """Read the keystore password from the file the user named.

    Args:
        path: The value of ``--keystore-password-file``.
        encoding: Text encoding; the locale's when omitted (as before).

    Returns:
        The file's content without surrounding whitespace.

    Raises:
        PasswordFileUnreadable: The file cannot be opened, read or decoded.
    """
    return password_file_text(path, "keystore password", encoding)


def read_keystore_password_file(path, encoding: Optional[str] = None) -> str:
    """Read ``--keystore-password-file`` or stop the command.

    The reason is printed regardless of ``--quiet`` and the process exits
    with status 1 (gitlab#339).

    Args:
        path: The value of ``--keystore-password-file``.
        encoding: Text encoding; the locale's when omitted.

    Returns:
        The file's content without surrounding whitespace.
    """
    try:
        return keystore_password_file_text(path, encoding)
    except PasswordFileUnreadable as error:
        eprint(f"Error: {error}")
        sys.exit(1)


def tty_write(message: str) -> bool:
    """Write a message directly to the controlling terminal.

    Uses /dev/tty on Unix and msvcrt.putwch() on Windows, so the message
    is visible to the user regardless of stdout/stderr redirection.
    Falls back to stderr if no terminal is available.

    Args:
        message: The text to display (may contain emoji / non-ASCII).

    Returns:
        True if the message was written to a real terminal (/dev/tty or
        console), False if it fell back to stderr.
    """
    # Windows: write character-by-character via msvcrt (same as getpass)
    if sys.platform == "win32":
        try:
            import msvcrt

            for ch in message:
                msvcrt.putwch(ch)
            return True
        except Exception:
            pass
    else:
        # Unix: write to /dev/tty
        try:
            with open("/dev/tty", "w") as _tty:
                _tty.write(message)
                _tty.flush()
            return True
        except OSError:
            pass

    # Fallback: stderr with emoji safety
    try:
        sys.stderr.write(message)
        sys.stderr.flush()
    except UnicodeEncodeError:
        # Strip non-ASCII (emoji) and retry
        safe = message.encode("ascii", errors="ignore").decode("ascii")
        sys.stderr.write(safe)
        sys.stderr.flush()
    return False


def tty_clear_line() -> None:
    """Erase the current line on the terminal using ANSI escape codes.

    Moves cursor up one line and clears it.  Uses the same terminal
    detection as tty_write (console on Windows, /dev/tty on Unix).
    No-op if no terminal is available.
    """
    _ansi = "\033[A\033[K"
    if sys.platform == "win32":
        try:
            import msvcrt

            for ch in _ansi:
                msvcrt.putwch(ch)
            return
        except Exception:
            pass
    else:
        try:
            with open("/dev/tty", "w") as _tty:
                _tty.write(_ansi)
                _tty.flush()
            return
        except OSError:
            pass

    # Fallback: stderr if it's a TTY (ANSI escapes only work on terminals)
    if sys.stderr.isatty():
        sys.stderr.write(_ansi)
        sys.stderr.flush()


def expand_glob_patterns(pattern):
    """
    Expand glob patterns into a list of matching files and directories.

    Args:
        pattern (str): Glob pattern to expand

    Returns:
        list: List of matching file and directory paths
    """
    return glob.glob(pattern)


def generate_strong_password(
    length, use_lowercase=True, use_uppercase=True, use_digits=True, use_special=True
):
    """
    Generate a cryptographically strong random password with customizable character sets.

    Args:
        length (int): Length of the password to generate
        use_lowercase (bool): Include lowercase letters
        use_uppercase (bool): Include uppercase letters
        use_digits (bool): Include digits
        use_special (bool): Include special characters

    Returns:
        str: The generated password
    """
    if length < 8:
        length = 8  # Enforce minimum safe length

    # Create the character pool based on selected options
    char_pool = ""
    required_chars = []

    if use_lowercase:
        char_pool += string.ascii_lowercase
        required_chars.append(secrets.choice(string.ascii_lowercase))

    if use_uppercase:
        char_pool += string.ascii_uppercase
        required_chars.append(secrets.choice(string.ascii_uppercase))

    if use_digits:
        char_pool += string.digits
        required_chars.append(secrets.choice(string.digits))

    if use_special:
        char_pool += string.punctuation
        required_chars.append(secrets.choice(string.punctuation))

    # If no options selected, default to alphanumeric
    if not char_pool:
        char_pool = string.ascii_lowercase + string.ascii_uppercase + string.digits
        required_chars = [
            secrets.choice(string.ascii_lowercase),
            secrets.choice(string.ascii_uppercase),
            secrets.choice(string.digits),
        ]

    # Ensure we have room for all required characters
    if len(required_chars) > length:
        required_chars = required_chars[:length]

    # Use secure memory if enabled
    try:
        from .secure_memory import SecureBytes, secure_memzero

        # Use SecureBytes for generating the password
        password_chars = SecureBytes()

        # Add all required characters
        password_chars.extend([ord(c) for c in required_chars])

        # Fill remaining length with random characters from the pool
        remaining_length = length - len(required_chars)
        for _ in range(remaining_length):
            password_chars.append(ord(secrets.choice(char_pool)))

        # Shuffle to ensure required characters aren't in predictable positions
        # Use Fisher-Yates algorithm for in-place shuffle
        for i in range(len(password_chars) - 1, 0, -1):
            j = secrets.randbelow(i + 1)
            password_chars[i], password_chars[j] = password_chars[j], password_chars[i]

        # Convert to string
        password = "".join(chr(c) for c in password_chars)

        # Clean up the secure byte array
        secure_memzero(password_chars)

        return password

    except ImportError:
        # Fall back to standard approach if secure_memory is not available
        eprint("Secure memory module not found, cannot generate strong password.")
        return False


def display_password_with_timeout(password, timeout_seconds=10):
    """
    Display a password to the screen with a timeout, then clear it.

    Args:
        password (str): The password to display
        timeout_seconds (int): Number of seconds to display the password
    """
    # Store the original signal handler
    original_sigint = signal.getsignal(signal.SIGINT)

    # Flag to track if Ctrl+C was pressed
    interrupted = False

    # Custom signal handler for SIGINT
    def sigint_handler(signum, frame):
        nonlocal interrupted
        interrupted = True
        # Restore original handler immediately to allow normal Ctrl+C behavior
        signal.signal(signal.SIGINT, original_sigint)

    try:
        # Set our custom handler
        signal.signal(signal.SIGINT, sigint_handler)

        eprint("\n" + "=" * 60)
        eprint(" GENERATED PASSWORD ".center(60, "="))
        eprint("=" * 60)
        eprint(f"\nPassword: {password}")
        eprint("\nSAVE THIS PASSWORD NOW -- this is the only time it is shown.")
        eprint("If you lose it, the data CANNOT be recovered.")
        eprint(
            "\nIt will be hidden from view in {0} seconds (a screen repaint, "
            "not an erase).".format(timeout_seconds)
        )
        eprint("Press Ctrl+C to hide it immediately.")
        eprint("=" * 60)

        # Countdown timer
        for remaining in range(timeout_seconds, 0, -1):
            if interrupted:
                break
            eprint(f"\rTime remaining: {remaining} seconds...", end="", flush=True)
            # Sleep in small increments to check for interruption more
            # frequently
            for _ in range(10):
                if interrupted:
                    break
                time.sleep(0.1)

    finally:
        # Restore original signal handler no matter what
        signal.signal(signal.SIGINT, original_sigint)

        # The visible screen is repainted, and that is ALL that happens. The
        # escape sequence removes nothing from scrollback, from a pipe, from
        # a script(1) transcript or from a CI log, so the old wording -- an
        # announcement that the password had been cleared from the screen --
        # was false. gitlab#152 removed that claim from the `encrypt
        # --random` path; it survived here, on the other command that shows
        # a generated password (gitlab#182). Claiming it is worse than saying nothing, because the
        # user stops taking their own precautions.
        if interrupted:
            eprint("\n\nHiding password from view (interrupted by user)...")
        else:
            eprint("\n\nHiding password from view...")

        # \033[2J clears the visible screen, \033[H moves cursor to home.
        sys.stderr.write("\033[2J\033[H")
        sys.stderr.flush()

        eprint("The password is no longer on screen, but this is only a repaint:")
        eprint("it remains in scrollback, and in any pipe, transcript or CI log")
        eprint("that captured this session. Clear those yourself if it matters.")


#: Destinations that are streams by NAME: written as the stream the user named.
PASSTHROUGH_OUTPUT_NAMES = frozenset({"/dev/stdout", "/dev/stderr", "/dev/null"})
PASSTHROUGH_OUTPUT_PREFIXES = ("/dev/fd/", "/proc/self/fd/")

#: False where the mode of an output cannot be set through its descriptor
#: (Windows): the caller then sets it by path after the write, as it did
#: before gitlab#423.
DESCRIPTOR_MODE_SUPPORTED = hasattr(os, "fchmod") and os.name != "nt"

#: What the command line found at an output path when it claimed it, before
#: any credential was used. The writer accepts at the write only what agrees
#: with that (gitlab#423): absolute path -> (kind, (st_dev, st_ino) or None).
OUTPUT_RESERVED = "reserved"  # created exclusively, empty, by this run
OUTPUT_ABSENT = "absent"  # nothing was there, and nothing was reserved
OUTPUT_STREAM = "stream"  # a device or the user's own FIFO was there
OUTPUT_FILE = "file"  # a new file, or the user's own regular file, is expected
_output_claims: dict = {}


def _claim_key(path) -> Optional[str]:
    """The registry key of an output path, or None when it has no usable form."""
    try:
        return os.path.abspath(os.fspath(path))
    except (OSError, ValueError, TypeError):
        return None


def remember_output_claim(path, kind: str, entry=None) -> None:
    """Record what an output path was when the run claimed it (gitlab#423).

    Args:
        path: The output path.
        kind: One of the ``OUTPUT_*`` kinds.
        entry: ``os.stat`` result of what was found, where an identity matters.
    """
    key = _claim_key(path)
    if key is None:
        return
    identity = None if entry is None else (entry.st_dev, entry.st_ino)
    _output_claims[key] = (kind, identity)


def remember_reserved_output(path, entry) -> None:
    """Record the identity of an output reservation (gitlab#423).

    Args:
        path: The reserved path.
        entry: ``os.fstat`` result of the descriptor that created it.
    """
    remember_output_claim(path, OUTPUT_RESERVED, entry)


def remember_unreserved_output(path) -> None:
    """Record an output that is claimed without creating it (gitlab#423).

    For the destinations the command line cannot reserve (a stream the user
    named, or a payload that is not classified yet): what is there now is
    noted, and the writer refuses anything else at the write. A FIFO put at
    the path in between would otherwise receive the plaintext.

    Args:
        path: The output path.
    """
    try:
        entry = os.stat(path)  # a link is judged by its target, as at the claim
    except OSError:
        remember_output_claim(path, OUTPUT_ABSENT)
        return
    if stat.S_ISREG(entry.st_mode) or stat.S_ISDIR(entry.st_mode):
        return  # not a case this records; the caller decides about files
    remember_output_claim(path, OUTPUT_STREAM, entry)


def output_claim(path):
    """The recorded claim of ``path``: ``(kind, identity)`` or None.

    Args:
        path: The output path.
    """
    return _output_claims.get(_claim_key(path))


def forget_reserved_output(path) -> None:
    """Drop the recorded claim of a path (released or committed).

    Args:
        path: The path that was claimed.
    """
    _output_claims.pop(_claim_key(path), None)


def forget_all_output_claims() -> None:
    """Drop every recorded claim: a run begins or has ended (gitlab#423).

    A long-lived process would otherwise judge a later run by the files of an
    earlier one.
    """
    _output_claims.clear()


def _refuse_distinct_output(name: str, reason: str, cause=None):
    """Report and raise the refusal of an output destination.

    Args:
        name: The destination as the user gave it.
        reason: Why it is not written (no secret, no file content).
        cause: The OS error behind it, if any.

    Raises:
        ValidationError: Always.
    """
    from .crypt_errors import ValidationError

    eprint(f"Refusing to write {sanitize_for_display(name)}: {reason}")
    error = ValidationError(f"Refusing to write the output: {reason}")
    if cause is not None:
        raise error from cause
    raise error


_LINK_REASON = (
    "it is a symbolic link to something that is not a device or a FIFO of yours "
    "(write to its target explicitly if that is intended)"
)


def _is_own(entry) -> bool:
    """Whether a file belongs to the effective user (always true without uids)."""
    return not hasattr(os, "geteuid") or entry.st_uid == os.geteuid()


def _existing_output_refusal(entry, claim, via_link: bool) -> Optional[str]:
    """Why an EXISTING entry, seen through its descriptor, is not written.

    Args:
        entry: ``os.fstat`` of the opened destination (nothing truncated yet).
        claim: The recorded ``(kind, identity)`` of the path, or None.
        via_link: True when the path is a symbolic link that was followed.

    Returns:
        Optional[str]: The reason, or None when it may be written.
    """
    kind, recorded = claim if claim else (None, None)
    identity = (entry.st_dev, entry.st_ino)
    if stat.S_ISREG(entry.st_mode):
        if via_link:
            return _LINK_REASON
        if not _is_own(entry):
            return "the existing file belongs to another user"
        if entry.st_nlink > 1:
            return "the existing file has more than one name (a hard link)"
        if kind == OUTPUT_RESERVED and recorded is not None and recorded != identity:
            # Some file systems (FUSE) give a file another number once its
            # descriptor is closed; the empty file of the user is then taken
            # for the reservation, as before the identity was recorded
            # (gitlab#350). Anything with content is not the reservation.
            if entry.st_size != 0:
                return "it is not the file that was reserved for this run any more"
        elif kind == OUTPUT_ABSENT and entry.st_size != 0:
            return "a file appeared there after the run began"
        elif kind == OUTPUT_STREAM:
            return "it was a stream when the run began and is a file now"
        return None
    # Not a regular file. It is written only where a stream was named.
    if kind in (OUTPUT_RESERVED, OUTPUT_ABSENT, OUTPUT_FILE):
        return "it was replaced by something that is not a regular file"
    if stat.S_ISSOCK(entry.st_mode):
        return "it is a socket, which cannot be written like a file"
    if stat.S_ISFIFO(entry.st_mode):
        if not _is_own(entry):
            return "the FIFO there belongs to another user"
    elif not (stat.S_ISCHR(entry.st_mode) or stat.S_ISBLK(entry.st_mode)):
        return "it is neither a regular file nor a stream"
    if kind == OUTPUT_STREAM and recorded is not None and recorded != identity:
        return "it is not the stream that was there when the run began"
    return None


#: What an open answers for a symbolic link under O_NOFOLLOW (EMLINK: FreeBSD).
_LINK_ERRNOS = (errno.ELOOP, errno.EMLINK)


def _may_follow_link(claim) -> bool:
    """Whether a symbolic link at an output may be opened at all (gitlab#423).

    Only where the path was a stream through that link when the command line
    claimed it, or where nobody claimed it (a library caller naming a link to
    a device). Where a regular file is expected - a reservation, a not yet
    existing output, a derived name - a link that appeared is refused without
    being opened: opening alone already touches its target (a terminal, a
    watchdog device, a FIFO somebody reads).

    Args:
        claim: The recorded ``(kind, identity)`` of the path, or None.
    """
    return claim is None or claim[0] == OUTPUT_STREAM


def _open_existing_output(name: str, base: int, claim=None):
    """Open what is at ``name`` for writing without creating or truncating.

    A symbolic link is followed only where :func:`_may_follow_link` allows
    it, and only to be judged through the descriptor afterwards (a device or
    the user's own FIFO is written, a regular file never is).

    Args:
        name: The destination.
        base: The open flags, with ``O_NOFOLLOW`` where the platform has it.
        claim: The recorded ``(kind, identity)`` of the path, or None.

    Returns:
        ``(fd, via_link)``; ``fd`` is None when the entry vanished meanwhile.

    Raises:
        ValidationError: A link where a file is expected, or an entry that
            cannot be written as a stream of the user.
        OSError: The entry cannot be opened.
    """
    nonblock = getattr(os, "O_NONBLOCK", 0)
    follow = base & ~getattr(os, "O_NOFOLLOW", 0)
    try:
        return os.open(name, base | nonblock), False
    except FileNotFoundError:
        return None, False
    except OSError as exc:
        if exc.errno in _LINK_ERRNOS:
            via_link = True
        elif exc.errno == errno.ENXIO:
            via_link = False
        else:
            raise
    if via_link:
        if not _may_follow_link(claim):
            _refuse_distinct_output(
                name, "a symbolic link was put there after the run began; it is not opened"
            )
        try:
            return os.open(name, follow | nonblock), True
        except FileNotFoundError as exc:
            _refuse_distinct_output(name, "it is a symbolic link that leads nowhere", exc)
        except OSError as exc:
            if exc.errno != errno.ENXIO:
                raise
    # ENXIO: a FIFO nobody reads yet, or a socket. Waiting for the reader
    # means a blocking open; only the user's own FIFO is waited for (the
    # descriptor is judged again by the caller once it is open).
    try:
        waiting = os.stat(name) if via_link else os.lstat(name)
    except OSError:
        return None, False
    if stat.S_ISSOCK(waiting.st_mode):
        _refuse_distinct_output(name, "it is a socket, which cannot be written like a file")
    if not stat.S_ISFIFO(waiting.st_mode):
        _refuse_distinct_output(name, "it cannot be opened for writing (no such device)")
    if not _is_own(waiting):
        _refuse_distinct_output(name, "the FIFO there belongs to another user")
    if claim is not None and claim[0] != OUTPUT_STREAM:
        # a FIFO where a regular file is expected: refused without waiting
        # for its reader
        _refuse_distinct_output(name, "it was replaced by something that is not a regular file")
    return os.open(name, follow if via_link else base), via_link


def open_distinct_output(output_file, owner_only: bool = True):
    """Open a destination that is not the input for writing (gitlab#350, gitlab#423).

    What is written is decided on the descriptor, after the open and before
    anything is truncated:

    * a new file is created exclusively (owner-only unless ``owner_only`` is
      False);
    * an existing regular file is taken only if it belongs to the user, has a
      single name and is not reached through a link - and, where the command
      line reserved the path, is the reserved file (or, on file systems that
      renumber files, the user's empty file);
    * a device, or a FIFO of the user, is written as the stream it is - also
      through a symbolic link - but only where a stream was there when the
      command line claimed the output: a FIFO put in place of a reservation,
      of a not yet existing output or of a derived output name is refused;
    * the fixed ``/dev`` and ``/proc`` stream names are opened by name.

    Args:
        output_file: The destination path.
        owner_only: False for an output that is not secret (a signature): its
            mode then follows the umask and is left as it is.

    Returns:
        A binary file object opened for writing.

    Raises:
        ValidationError: The destination is refused.
        OSError: It cannot be opened for another reason.
    """
    name = str(output_file)
    if name in PASSTHROUGH_OUTPUT_NAMES or name.startswith(PASSTHROUGH_OUTPUT_PREFIXES):
        return open(output_file, "wb")  # the stream the user named
    claim = output_claim(name)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    base = (
        os.O_WRONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOCTTY", 0)  # a terminal named as output never becomes ours
        | nofollow
    )
    if not nofollow and os.path.islink(name):
        # no O_NOFOLLOW here (Windows): looked at before and compared after
        _refuse_distinct_output(name, _LINK_REASON)
    fd = None
    via_link = False
    for _attempt in range(3):
        try:
            # a new file: created by this call, so it is the user's, has one
            # name and no earlier content
            fd = os.open(name, base | os.O_CREAT | os.O_EXCL, 0o600 if owner_only else 0o666)
        except FileExistsError:
            pass
        except OSError as exc:
            if exc.errno not in _LINK_ERRNOS:
                raise
        else:
            if claim is not None:
                remember_output_claim(name, OUTPUT_FILE)
            return open(fd, "wb")
        fd, via_link = _open_existing_output(name, base, claim)
        if fd is not None:
            break
    if fd is None:
        _refuse_distinct_output(name, "it keeps changing while it is opened")
    try:
        entry = os.fstat(fd)
        reason = _existing_output_refusal(entry, claim, via_link)
        if reason is None and not nofollow:
            named = os.lstat(name)
            if stat.S_ISLNK(named.st_mode) or (named.st_dev, named.st_ino) != (
                entry.st_dev,
                entry.st_ino,
            ):
                reason = "it changed while it was opened"
        if reason is not None:
            _refuse_distinct_output(name, reason)
        if stat.S_ISREG(entry.st_mode):
            os.ftruncate(fd, 0)
            if owner_only and DESCRIPTOR_MODE_SUPPORTED:
                os.fchmod(fd, 0o600)
            if claim is not None:
                # written by this run: a later rewrite of the same output
                # (the keystore key id) finds the user's own file there
                remember_output_claim(name, OUTPUT_FILE)
        elif hasattr(os, "set_blocking"):
            os.set_blocking(fd, True)  # a stream the user named
        return open(fd, "wb")
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def safe_open_file(file_path, mode, secure_mode=False, allow_special_files=True):
    """
    Safely open a file with optional symlink protection using O_NOFOLLOW.

    This function provides protection against TOCTOU (Time-Of-Check-Time-Of-Use)
    symlink attacks by using the O_NOFOLLOW flag on POSIX systems. When secure_mode
    is enabled, the function will atomically reject symbolic links at the OS level,
    preventing attackers from replacing legitimate files with symlinks between
    validation and file access.

    Args:
        file_path (str): Path to the file to open
        mode (str): File open mode ('r', 'w', 'rb', 'wb', 'r+b', 'a', etc.)
        secure_mode (bool): If True, use O_NOFOLLOW to reject symlinks. Default: False
        allow_special_files (bool): If True, allow special files like /dev/stdin. Default: True

    Returns:
        File object: Opened file handle

    Raises:
        ValidationError: If symlink encountered in secure_mode
        OSError: If file cannot be opened

    Security:
        - Uses O_NOFOLLOW on POSIX systems (Linux, macOS, BSD) for atomic symlink rejection
        - Falls back to os.path.islink() check on Windows (small TOCTOU window remains)
        - Always uses O_CLOEXEC to prevent file descriptor leaks to child processes
        - Bypasses symlink checks for special files (/dev/*, /proc/*, etc.) when allow_special_files=True

    Example:
        # D-Bus service (secure mode - reject symlinks)
        with safe_open_file("/tmp/untrusted.txt", "rb", secure_mode=True) as f:
            data = f.read()

        # CLI usage (allow symlinks for backward compatibility)
        with safe_open_file("myfile.txt", "rb", secure_mode=False) as f:
            data = f.read()
    """
    from .crypt_errors import ValidationError

    # List of special files/paths that should bypass symlink checks
    # These are typically system-provided special files, pipes, or pseudo-filesystems
    special_file_prefixes = (
        "/dev/stdin",
        "/dev/stdout",
        "/dev/stderr",  # Standard streams
        "/dev/fd/",  # File descriptor pseudo-files
        "/dev/null",
        "/dev/zero",
        "/dev/random",
        "/dev/urandom",  # Special devices
        "/proc/",  # Linux process filesystem
        "/sys/",  # Linux system filesystem
    )

    # Check if this is a special file that should bypass security checks
    is_special_file = allow_special_files and (
        file_path in special_file_prefixes[:6]
        or any(file_path.startswith(prefix) for prefix in special_file_prefixes)
    )

    # If not in secure mode or is a special file, use standard open()
    if not secure_mode or is_special_file:
        return open(file_path, mode)

    # Secure mode: Use O_NOFOLLOW to atomically reject symlinks
    # Convert mode string to os.open() flags
    mode_flags = {
        "r": os.O_RDONLY,
        "rb": os.O_RDONLY,
        "w": os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
        "wb": os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
        "a": os.O_WRONLY | os.O_CREAT | os.O_APPEND,
        "ab": os.O_WRONLY | os.O_CREAT | os.O_APPEND,
        "r+": os.O_RDWR,
        "r+b": os.O_RDWR,
        "w+": os.O_RDWR | os.O_CREAT | os.O_TRUNC,
        "w+b": os.O_RDWR | os.O_CREAT | os.O_TRUNC,
        "a+": os.O_RDWR | os.O_CREAT | os.O_APPEND,
        "a+b": os.O_RDWR | os.O_CREAT | os.O_APPEND,
    }

    if mode not in mode_flags:
        raise ValueError(f"Unsupported file mode: {mode}")

    flags = mode_flags[mode]

    # Add security flags
    # O_NOFOLLOW: Fail if path is a symbolic link (POSIX systems)
    # O_CLOEXEC: Close file descriptor on exec() to prevent leaks to child processes
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC

    # Attempt to open the file with O_NOFOLLOW protection
    try:
        # On POSIX systems, O_NOFOLLOW will cause open() to fail with ELOOP if path is a symlink
        fd = os.open(file_path, flags, 0o600)  # Secure permissions: owner read/write only
        # On Windows, os.open() mode bits are insufficient — apply real ACLs
        if sys.platform == "win32":
            from openssl_encrypt.modules.file_permissions import PermissionLevel, set_permissions

            try:
                set_permissions(file_path, PermissionLevel.OWNER_ONLY)
            except Exception:
                pass  # Best-effort; POSIX umask already handles non-Windows
    except OSError as e:
        # ELOOP (errno 40): Too many symbolic links (triggered by O_NOFOLLOW on symlink)
        # ENOENT (errno 2): File not found (may occur on some systems for symlinks)
        if e.errno == errno.ELOOP or (e.errno == errno.ENOENT and os.path.islink(file_path)):
            raise ValidationError(
                f"Symlink attack blocked: '{file_path}' is a symbolic link. "
                f"D-Bus service does not follow symlinks for security reasons."
            )
        # Re-raise other OS errors (permissions, disk full, etc.)
        raise

    # Fallback check for systems without O_NOFOLLOW (e.g., older Windows)
    # Note: This introduces a small TOCTOU window but provides defense-in-depth
    if not hasattr(os, "O_NOFOLLOW"):
        try:
            if os.path.islink(file_path):
                os.close(fd)  # Clean up file descriptor
                raise ValidationError(
                    f"Symlink blocked: '{file_path}' is a symbolic link. "
                    f"D-Bus service does not follow symlinks for security reasons."
                )
        except OSError:
            # If islink() fails, assume it's not a symlink and continue
            pass

    # Convert file descriptor to file object
    # Determine if binary or text mode based on 'b' in mode string
    fdopen_mode = mode if "b" in mode else mode + "t"

    try:
        return os.fdopen(fd, fdopen_mode)
    except Exception:
        # If fdopen fails, ensure we close the file descriptor to avoid leaks
        os.close(fd)
        raise


def password_to_bytes(text: str) -> bytes:
    """Encode a password as the CLI does everywhere (gitlab#360).

    ``surrogateescape`` round-trips bytes that os.environ / argv decoded the
    same way, so an undecodable terminal or environment byte stays the same
    password byte. A lone HIGH surrogate cannot be encoded at all; a strict
    ``str.encode`` would raise a ``UnicodeEncodeError`` whose text embeds the
    character and its position -- replaced here by a fixed message.

    Args:
        text: The password as entered.

    Returns:
        The password bytes.

    Raises:
        ValueError: If the text cannot be encoded.
    """
    try:
        return text.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        raise ValueError(
            "The password contains a character that cannot be encoded (unpaired "
            "surrogate); check the terminal or environment encoding"
        ) from None


def _unlink_symlink(path, quiet):
    """Remove a symbolic link itself (never its target) during a directory shred.

    Args:
        path: The link.
        quiet: Suppress the progress message.

    Returns:
        True if the link is gone, False otherwise.
    """
    try:
        os.unlink(path)
    except OSError as e:
        if not quiet:
            eprint(f"Could not remove symbolic link {sanitize_for_display(str(path))}: {e}")
        return False
    if not quiet:
        eprint(f"Removed symbolic link (target untouched): {sanitize_for_display(str(path))}")
    return True


_SHRED_IS_A_LINK = "it is a symbolic link"


def _dotdot_leaves_a_link(literal: str) -> bool:
    """Whether a ``..`` of a path removes a component that is a symbolic link.

    Normalising ``a/link/../x`` to ``a/x`` is only the same entry if ``link``
    is no link: the operating system goes to the parent of the link's TARGET.
    Each prefix that a ``..`` removes is looked at with ``lstat``.

    Args:
        literal: An absolute path as given, not normalised.

    Returns:
        bool: True when the normalised name is not what the system reaches.
    """
    drive, rest = os.path.splitdrive(literal)
    if os.altsep:
        rest = rest.replace(os.altsep, os.sep)
    kept: list = []
    for part in rest.split(os.sep):
        if part in ("", "."):
            continue
        if part != "..":
            kept.append(part)
            continue
        if not kept:
            continue
        if os.path.islink(drive + os.sep + os.sep.join(kept)):
            return True
        kept.pop()
    return False


def shred_target(path):
    """The entry a shred request names, and why it is not shredded (gitlab#421).

    The path is made absolute and normalised WITHOUT resolving links, so
    ``link/.``, ``link/./`` and ``link/sub/..`` name the link itself and not
    the directory behind it - ``os.path.islink`` answers for those spellings
    what it answers for the target, and a walk then descends into the tree
    the link points to. A path whose ``..`` steps back out of a link is
    refused as well: normalising it would name another entry than the
    operating system reaches.

    Args:
        path: The path as the caller gave it.

    Returns:
        ``(normalised path, reason)``; ``reason`` is None when the entry may
        be shredded and a short text (no path) when it must not.
    """
    text = os.fspath(path)
    absolute = os.path.abspath(text)  # abspath normalises: no "." or ".." left
    try:
        if os.path.islink(absolute):
            return absolute, _SHRED_IS_A_LINK
        literal = os.path.join(os.getcwd(), text) if not os.path.isabs(text) else text
        if _dotdot_leaves_a_link(literal):
            # whether or not the name the system would reach exists: with
            # link -> /elsewhere/d and no /elsewhere/x, "link/../x" must not
            # become "./x" (gitlab#421 review)
            return absolute, "it steps back ('..') out of a symbolic link"
        if os.path.lexists(literal) and os.path.realpath(literal) != os.path.realpath(absolute):
            return absolute, "it steps back ('..') out of a symbolic link"
    except (OSError, ValueError):
        return absolute, "it cannot be examined"
    return absolute, None


def secure_shred_file(file_path, passes=3, quiet=False, secure_mode=False, own_input=False):
    """
    Securely delete a file by overwriting its contents multiple times with random data
    before unlinking it from the filesystem.

    Args:
        file_path: Path to the file to securely delete
        passes: Number of overwrite passes (default: 3)
        quiet: Suppress output messages (default: False)
        own_input: True when the file is the input of the running encrypt or
            decrypt (``--shred``); a file with other names is then wiped
            without the hard-link rule
        secure_mode: Retained for API compatibility and propagated to the
            recursive directory shred; the overwrite itself always opens with
            O_NOFOLLOW and a symbolic link given as the target is refused
            outright (gitlab#358), so the flag no longer changes behaviour

    Note:
        Only the final path component is protected against symlink swaps;
        a symbolic link in a PARENT directory is followed by the OS.

    Returns:
        bool: True if file was successfully shredded, False otherwise
    """
    # gitlab#350: fewer than one pass would truncate and unlink without ever
    # overwriting -- "shredded" with the data still recoverable. The CLI
    # refuses such a value at parse time; a library caller gets one pass and
    # a warning (printed regardless of ``quiet``: a wrong safety parameter is
    # never silent).
    if isinstance(passes, bool) or not isinstance(passes, int) or passes < 1:
        eprint(
            f"WARNING: shred passes must be a positive integer (got {passes!r}); "
            "using 1 overwrite pass."
        )
        passes = 1

    # Skip special device files (stdin, stdout, stderr, pipes, etc.)
    if file_path in (
        "/dev/stdin",
        "/dev/stdout",
        "/dev/stderr",
    ) or file_path.startswith("/dev/fd/"):
        if not quiet:
            eprint(
                "Skipping shred for special device file: " f"{sanitize_for_display(str(file_path))}"
            )
        return False

    # gitlab#358: never follow a symbolic link. The old realpath()
    # canonicalisation shredded whatever a link pointed at -- a link planted
    # in a shared directory, or a file the user had merely linked to and then
    # encrypted with --shred. A link given as the target is refused; shred the
    # target explicitly if that is what is meant. (lexists: a dangling link
    # is a link too.)
    # gitlab#421: judged on the normalised name - "link/." and "link/sub/.."
    # are that link, although islink() of those spellings says otherwise.
    named = file_path
    file_path, refusal = shred_target(file_path)
    if refusal:
        if not quiet:
            what = (
                "Refusing to shred a symbolic link: "
                if refusal == _SHRED_IS_A_LINK
                else f"Refusing to shred a path where {refusal}: "
            )
            eprint(
                f"{what}{sanitize_for_display(str(named))} "
                "(shred its target explicitly if that is intended)"
            )
        return False

    if not os.path.exists(file_path):
        if not quiet:
            eprint(f"File not found: {sanitize_for_display(str(file_path))}")
        return False

    # Handle directory recursively
    if os.path.isdir(file_path):
        if not quiet:
            eprint(f"\nRecursively shredding directory: {sanitize_for_display(str(file_path))}")

        success = True
        # First, process all files and subdirectories (bottom-up)
        for root, dirs, files in os.walk(file_path, topdown=False):
            # Process files first. A symlinked member is unlinked, never
            # followed: only the link belongs to this tree (gitlab#358).
            for name in files:
                full_path = os.path.join(root, name)
                if os.path.islink(full_path):
                    if not _unlink_symlink(full_path, quiet):
                        success = False
                    continue
                if not secure_shred_file(full_path, passes, quiet, secure_mode=secure_mode):
                    success = False

            # Then remove empty directories (a symlink to a directory is
            # listed here by os.walk and is unlinked, not descended into)
            for name in dirs:
                dir_path = os.path.join(root, name)
                if os.path.islink(dir_path):
                    if not _unlink_symlink(dir_path, quiet):
                        success = False
                    continue
                try:
                    os.rmdir(dir_path)
                    if not quiet:
                        eprint(f"Removed directory: {sanitize_for_display(str(dir_path))}")
                except OSError:
                    # Directory might not be empty yet due to failed deletions
                    if not quiet:
                        eprint(f"Could not remove directory: {sanitize_for_display(str(dir_path))}")
                    success = False

        # Finally remove the root directory
        try:
            os.rmdir(file_path)
            if not quiet:
                eprint(f"Removed directory: {sanitize_for_display(str(file_path))}")
        except OSError:
            if not quiet:
                eprint(f"Could not remove directory: {sanitize_for_display(str(file_path))}")
            success = False

        return success

    try:
        # gitlab#358: inspect and prepare the entry through a descriptor opened
        # with O_NOFOLLOW -- never by path, so a link swapped in since the check
        # above cannot redirect the stat or the chmod. Anything but a regular
        # file (device, FIFO, link) is refused.
        # O_NONBLOCK: opening a FIFO without a writer would otherwise block here
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        try:
            fd = os.open(file_path, flags)
        except PermissionError:
            # gitlab#369: a file without owner-read permission (mode 0200) can
            # still be inspected and overwritten through a write-only
            # descriptor; the same O_NOFOLLOW discipline applies. A file with
            # no owner permission at all (0000) fails both opens and is
            # refused -- changing its mode by path would reintroduce the
            # link race gitlab#358 closed.
            try:
                fd = os.open(file_path, (flags & ~getattr(os, "O_ACCMODE", 0o3)) | os.O_WRONLY)
            except OSError:
                if not quiet:
                    eprint(
                        "Refusing to shred: no read or write permission on "
                        f"{sanitize_for_display(str(file_path))}"
                    )
                return False
        except OSError:
            if not quiet:
                eprint(f"Refusing to shred: cannot open {sanitize_for_display(str(file_path))}")
            return False
        try:
            entry = os.fstat(fd)
            if not stat.S_ISREG(entry.st_mode):
                if not quiet:
                    eprint(
                        "Refusing to shred a non-regular file: "
                        f"{sanitize_for_display(str(file_path))}"
                    )
                return False
            if entry.st_nlink > 1 and not own_input:
                # 1.4 line: release 1.4.9 wiped such a file, so it still is
                # wiped - but not silently (gitlab#421). 1.5 refuses.
                eprint(
                    f"WARNING: {sanitize_for_display(str(file_path))} has other names "
                    "(hard links); they keep pointing at the overwritten content."
                )
            file_size = entry.st_size
            # Make the file owner-readable and -writable for the overwrite (on
            # the descriptor): the overwrite below opens it read-write
            _needed = stat.S_IRUSR | stat.S_IWUSR
            mode_widened = False
            original_mode = stat.S_IMODE(entry.st_mode)
            original_identity = (entry.st_dev, entry.st_ino)
            if (entry.st_mode & _needed) != _needed:
                mode_widened = True
                try:
                    if hasattr(os, "fchmod"):
                        os.fchmod(fd, stat.S_IMODE(entry.st_mode) | _needed)
                    else:  # Windows: no fchmod (and no O_NOFOLLOW guarantee anyway)
                        os.chmod(file_path, stat.S_IMODE(entry.st_mode) | _needed)
                except Exception as e:
                    if not quiet:
                        eprint(
                            "Could not change permissions for "
                            f"{sanitize_for_display(str(file_path))}: {sanitize_for_display(str(e))}"
                        )
        finally:
            os.close(fd)

        if file_size == 0:
            # For empty files, just remove them -- and say so if that fails
            try:
                os.unlink(file_path)
                return True
            except Exception as e:
                if not quiet:
                    eprint(
                        f"Could not remove file {sanitize_for_display(str(file_path))}: "
                        f"{sanitize_for_display(str(e))}"
                    )
                return False

        if not quiet:
            eprint(f"\nSecurely shredding file: {sanitize_for_display(str(file_path))}")
            eprint(f"File size: {file_size} bytes")
            eprint(f"Performing {passes} overwrite passes...")

        # Open the file for binary read/write without truncating
        overwritten = False
        try:
            # O_NOFOLLOW always: a link swapped in after the check above must
            # not redirect the overwrite (gitlab#358).
            with safe_open_file(file_path, "r+b", secure_mode=True) as f:
                # Use a 64KB buffer for efficient overwriting of large files
                buffer_size = min(65536, file_size)

                for pass_num in range(passes):
                    # Seek to the beginning of the file
                    f.seek(0)

                    # Track progress for large files
                    bytes_written = 0

                    # Determine the pattern for this pass (rotating through 3
                    # patterns)
                    pattern_type = pass_num % 3

                    if pattern_type == 0:
                        # First pattern: Random data
                        while bytes_written < file_size:
                            chunk_size = min(buffer_size, file_size - bytes_written)
                            random_bytes = os.urandom(chunk_size)
                            f.write(random_bytes)
                            bytes_written += chunk_size

                    elif pattern_type == 1:
                        # Second pattern: All ones (0xFF)
                        while bytes_written < file_size:
                            chunk_size = min(buffer_size, file_size - bytes_written)
                            f.write(b"\xff" * chunk_size)
                            bytes_written += chunk_size

                    else:
                        # Third pattern: All zeros (0x00)
                        while bytes_written < file_size:
                            chunk_size = min(buffer_size, file_size - bytes_written)
                            f.write(b"\x00" * chunk_size)
                            bytes_written += chunk_size

                    # Flush changes to disk
                    f.flush()
                    os.fsync(f.fileno())

            # Truncate the file
            with safe_open_file(file_path, "wb", secure_mode=True) as f:
                f.truncate(0)
            overwritten = True

        except Exception as e:
            # If overwriting fails, we'll still try to remove the file
            if not quiet:
                eprint(f"Error during file overwrite: {sanitize_for_display(str(e))}")

        if not overwritten and mode_widened:
            # review: the file was protected (no owner read/write) and the
            # overwrite still failed -- deleting it now would turn a refusal
            # into "removed without a completed overwrite"; leave it in place,
            # with the mode it had (gitlab#381: it stayed widened)
            _restore_fd = None
            try:
                _restore_fd = os.open(
                    file_path,
                    os.O_RDONLY
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_NONBLOCK", 0)
                    | getattr(os, "O_CLOEXEC", 0),
                )
                _now = os.fstat(_restore_fd)
                if (_now.st_dev, _now.st_ino) == original_identity and hasattr(os, "fchmod"):
                    os.fchmod(_restore_fd, original_mode)
            except OSError:
                pass
            finally:
                if _restore_fd is not None:
                    try:
                        os.close(_restore_fd)
                    except OSError:
                        pass
            if not quiet:
                eprint(
                    "Overwrite failed; the file was left in place: "
                    f"{sanitize_for_display(str(file_path))}"
                )
            return False

        # Attempt to remove the file
        try:
            os.unlink(file_path)
        except Exception as e:
            # Removal failed — report honestly
            if not quiet:
                eprint(
                    f"Could not remove file {sanitize_for_display(str(file_path))}: "
                    f"{sanitize_for_display(str(e))}"
                )
            return False
        if not overwritten:
            # gitlab#358: the content is still in the freed blocks -- a plain
            # unlink is not a shred and must never be reported as one.
            if not quiet:
                eprint(
                    "Removed without a completed overwrite (content may remain on disk): "
                    f"{sanitize_for_display(str(file_path))}"
                )
            return False
        return True

    except Exception as e:
        # Unexpected error during shredding
        if not quiet:
            eprint(f"\nError during secure deletion: {sanitize_for_display(str(e))}")
        return False


def security_recommendations_text() -> str:
    """Return the security-recommendations report as one string.

    Reuses show_security_recommendations() verbatim (its eprint stream is the
    single source of the report) by capturing stderr, so the JSON endpoint
    (gitlab#268) can never drift from the human report.

    Returns:
        The full report text.
    """
    import io
    from contextlib import redirect_stderr

    buf = io.StringIO()
    with redirect_stderr(buf):
        show_security_recommendations()
    return buf.getvalue()


def show_security_recommendations():
    """
    Display security recommendations for the different hashing algorithms.
    """
    eprint("\nSECURITY RECOMMENDATIONS")
    eprint("=======================\n")

    eprint("Password Hashing Algorithm Recommendations:")
    eprint("------------------------------------------")
    eprint("1. Argon2id (Recommended): Provides the best balance of security against")
    eprint("   side-channel attacks and GPU-based attacks. Winner of the Password")
    eprint("   Hashing Competition in 2015.")
    eprint("   - Recommended parameters:")
    eprint("     --enable-argon2 --argon2-time 3 --argon2-memory 65536 --argon2-parallelism 4\n")

    eprint("2. Scrypt: Strong memory-hard function that offers good protection")
    eprint("   against custom hardware attacks.")
    eprint("   - Recommended: --enable-scrypt --scrypt-n 16384 --scrypt-r 8 --scrypt-p 1\n")

    eprint("3. SHA3-256: Modern, NIST-standardized hash function with strong security properties.")
    eprint("   More resistant to length extension attacks than SHA-2 family (SHA-256/SHA-512).")
    eprint("   - Recommended: --sha3-256-rounds 10000 to 50000 for good security\n")

    eprint("4. PBKDF2: Deprecated. Files that use it can still be decrypted, but encrypt")
    eprint("   refuses --pbkdf2-iterations. Use Argon2id (see 1.) or the default profile")
    eprint("   (--standard).\n")

    eprint("Combining Hash Algorithms:")
    eprint("-------------------------")
    eprint("You can combine multiple algorithms for defense in depth:")
    eprint("Example: --enable-argon2 --argon2-time 3 --sha3-256-rounds 10000\n")

    # Check Argon2 availability and show appropriate message
    from .crypt_core import check_argon2_support

    argon2_available, version, supported_types = check_argon2_support()
    if argon2_available:
        eprint(f"Argon2 Status: AVAILABLE (version {version})")
        eprint(f"Supported variants: {', '.join('Argon2' + t for t in supported_types)}")
    else:
        eprint("Argon2 Status: NOT AVAILABLE")
        eprint("To enable Argon2 support, install the argon2-cffi package:")
        eprint("    pip install argon2-cffi")


#: Said instead of a decoding error of a prompt, whose text names a byte of
#: the password and where it stands (gitlab#424).
PASSWORD_NOT_TEXT = (
    "the password could not be read as text in the encoding of this "
    "environment. Give it in a file or descriptor, or fix the locale."
)


class PasswordNotTextError(ValueError):
    """What was entered at a prompt is no text in the environment's encoding.

    The message is fixed: it never carries a byte or a position of the input.
    """


def prompt_password(prompt: str) -> str:
    """Ask for a secret without echo - the one ``getpass`` call of the package.

    ``getpass`` reads through a strict text wrapper - the terminal, or stdin
    when there is none. A byte that is no text in the encoding of the
    environment raised a ``UnicodeDecodeError`` whose text names the byte and
    its position in the secret, and callers print what they catch. Which
    secrets are accepted is unchanged; only that error is replaced (and not
    chained) by one with a fixed message (gitlab#424).

    Args:
        prompt: The prompt text.

    Returns:
        str: What was entered.

    Raises:
        PasswordNotTextError: The input could not be decoded.
    """
    import getpass

    try:
        return getpass.getpass(prompt)
    except UnicodeError:
        raise PasswordNotTextError(PASSWORD_NOT_TEXT) from None


def prompt_and_read(prompt: str) -> str:
    """Write a prompt where the user will see it, then read one line.

    `input(prompt)` writes its prompt to STDOUT, but every warning that
    precedes a confirmation in this tool goes to stderr via eprint().
    Redirecting stdout therefore left the user with a frightening warning and
    an apparently hung program -- the question invisible, when typing
    anything other than "yes" is exactly what protects them (gitlab#174).

    tty_write() puts the prompt on /dev/tty so it survives redirection of
    either stream, falling back to stderr where there is no terminal.

    Args:
        prompt: The question to display, including any trailing space.

    Returns:
        The line the user typed, or "" at end of input -- an unattended run
        must resolve to the refusing answer, not raise.
    """
    tty_write(prompt)
    try:
        return input()
    except EOFError:
        return ""


def request_confirmation(message):
    """
    Ask the user for confirmation before proceeding with an action.

    Args:
        message (str): The confirmation message to display

    Returns:
        bool: True if the user confirmed (y/yes), False otherwise
    """
    response = prompt_and_read(f"{message} (y/N): ").strip().lower()
    return response == "y" or response == "yes"


def parse_metadata(encrypted_data):
    """
    Parse metadata from encrypted file content with security limits.

    This function securely parses metadata from encrypted file content
    with comprehensive size limits and validation to prevent DoS attacks.
    Designed to accommodate large Post-Quantum Cryptography (PQC) private
    keys while maintaining security boundaries.

    Args:
        encrypted_data (bytes): The encrypted file content to parse

    Returns:
        dict: Metadata dictionary if found and valid, empty dict otherwise

    Security Features:
        - Maximum metadata size limits (512KB total, 64KB per value)
        - Search range limits to prevent scanning huge files
        - JSON structure validation and type checking
        - Key count limits to prevent resource exhaustion
        - Unicode validation with error handling
    """
    # Security: Maximum metadata size to prevent DoS attacks
    # Note: PQC private keys can be large (ML-KEM-1024 ~3KB, HQC-256 ~7KB+, base64 encoded +33%)
    # Allow generous limit for legitimate PQC use while preventing massive DoS attacks
    MAX_METADATA_SIZE = 512 * 1024  # 512KB limit for metadata (accommodates large PQC keys)
    MAX_SEARCH_RANGE = 2 * 1024 * 1024  # Search first 2MB of file for metadata

    try:
        # Security: Limit search range to prevent scanning huge files
        search_data = (
            encrypted_data[:MAX_SEARCH_RANGE]
            if len(encrypted_data) > MAX_SEARCH_RANGE
            else encrypted_data
        )

        # Look for the METADATA marker
        metadata_marker = b"METADATA:"
        metadata_start = search_data.find(metadata_marker)

        if metadata_start < 0:
            return {}

        # Extract the JSON metadata with size limits
        metadata_start += len(metadata_marker)

        # Security: Limit search range for metadata end marker
        search_end = min(metadata_start + MAX_METADATA_SIZE, len(search_data))
        metadata_end = search_data.find(b":", metadata_start)

        # Security: Ensure metadata_end is within safe bounds
        if metadata_end < 0 or metadata_end > search_end:
            eprint("Warning: Metadata section too large or malformed, ignoring")
            return {}

        # Security: Additional size check for extracted metadata
        metadata_size = metadata_end - metadata_start
        if metadata_size > MAX_METADATA_SIZE:
            eprint(
                f"Warning: Metadata size ({metadata_size} bytes) exceeds limit ({MAX_METADATA_SIZE} bytes)"
            )
            return {}

        if metadata_size == 0:
            return {}

        # Security: Decode with error handling and size validation
        try:
            metadata_json = search_data[metadata_start:metadata_end].decode("utf-8")
        except UnicodeDecodeError as e:
            eprint(f"Warning: Invalid UTF-8 in metadata: {e}")
            return {}

        # Security: Validate JSON structure and size
        if len(metadata_json) > MAX_METADATA_SIZE:
            eprint(f"Warning: Metadata JSON too large ({len(metadata_json)} characters)")
            return {}

        # Security: Parse JSON with comprehensive validation (MED-8 fix)
        try:
            from .json_validator import (
                JSONSecurityError,
                JSONValidationError,
                secure_metadata_loads,
            )

            metadata = secure_metadata_loads(metadata_json)
        except (JSONSecurityError, JSONValidationError) as e:
            eprint(f"Warning: Secure JSON validation failed in metadata: {e}")
            return {}
        except ImportError:
            # Fallback to basic validation if json_validator is not available
            try:
                metadata = json.loads(metadata_json)
            except json.JSONDecodeError as e:
                eprint(f"Warning: Invalid JSON in metadata: {e}")
                return {}
        except Exception as e:
            eprint(f"Warning: Unexpected error in metadata JSON validation: {e}")
            return {}

        # Security: Ensure result is a dictionary and validate structure
        if not isinstance(metadata, dict):
            eprint("Warning: Metadata must be a JSON object, not array or primitive")
            return {}

        # Security: Limit the number of metadata keys to prevent resource exhaustion
        MAX_METADATA_KEYS = 100
        if len(metadata) > MAX_METADATA_KEYS:
            eprint(
                f"Warning: Too many metadata keys ({len(metadata)}), limit is {MAX_METADATA_KEYS}"
            )
            return {}

        # Security: Validate that all keys and values are reasonable
        for key, value in metadata.items():
            if not isinstance(key, str) or len(key) > 256:
                eprint(f"Warning: Invalid metadata key: {key}")
                return {}

            # Allow reasonable value types and sizes
            # Note: PQC private keys can be large when base64 encoded (up to ~15KB for largest keys)
            MAX_VALUE_SIZE = 64 * 1024  # 64KB per individual metadata value

            if isinstance(value, str) and len(value) > MAX_VALUE_SIZE:
                eprint(
                    f"Warning: Metadata value too long for key '{key}' ({len(value)} chars, max {MAX_VALUE_SIZE})"
                )
                return {}
            elif isinstance(value, (list, dict)) and len(str(value)) > MAX_VALUE_SIZE:
                eprint(
                    f"Warning: Complex metadata value too large for key '{key}' ({len(str(value))} chars, max {MAX_VALUE_SIZE})"
                )
                return {}

        return metadata

    except Exception as e:
        eprint(f"Error parsing metadata: {e}")
        return {}


class ExplicitAlgorithmAction(argparse.Action):
    """argparse action for ``--algorithm``: store the value and that it was given.

    gitlab#411. The parser default of ``encrypt --algorithm`` is ``fernet``,
    and the default profile used to read "the value is fernet" as "no
    algorithm was asked for" - and anything else it then replaced by its
    cascade. Whether the option was given is recorded here, from the parse
    itself: it holds for ``--algorithm x``, ``--algorithm=x`` and every
    abbreviation argparse accepts, on every parser that uses the action.
    """

    def __call__(self, parser, namespace, values, option_string=None):
        setattr(namespace, self.dest, values)
        setattr(namespace, "algorithm_explicit", True)


class ExplicitValueAction(argparse.Action):
    """argparse action: store the value and record that the option was given.

    Sets ``<dest>_explicit`` on the namespace (gitlab#411: an alias must not
    overwrite an ``--encryption-data`` the user typed, also when the value is
    the parser default).
    """

    def __call__(self, parser, namespace, values, option_string=None):
        setattr(namespace, self.dest, values)
        setattr(namespace, f"{self.dest}_explicit", True)
