"""Streaming chunked encryption/decryption for large files.

This module implements per-chunk AEAD encryption that keeps memory usage
constant (~2-3 MB) regardless of file size. Each chunk is independently
encrypted with its own HKDF-derived nonce and authentication tag.

Format version 12 uses a binary chunked payload:
    base64(JSON_metadata) : OESC <payload_version:u32le> [chunks...] <chunk_count:u32le> <hmac_commitment:32B>

Each chunk:
    [chunk_index: u32le] [ciphertext_len: u32le] [ciphertext + AEAD tag]

Security properties:
    - Nonce reuse prevention: HKDF-derived per-chunk from a random per-file prefix
      (>= 8 bytes; 16 for new files) + chunk index
    - Chunk reordering detection: chunk index bound in per-chunk AAD
    - Chunk truncation detection: chunk count in per-chunk AAD + trailer HMAC
    - Metadata tampering detection: metadata is AAD for every chunk's AEAD
"""

import base64
import hashlib
import hmac as hmac_module
import logging
import os
import secrets
import stat
import struct
import tempfile
from typing import Callable, List, Optional, Tuple, Union

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import (
    AESGCM,
    AESGCMSIV,
    AESOCB3,
    AESSIV,
    ChaCha20Poly1305,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .crypt_errors import AuthenticationError, DecryptionError, EncryptionError, ValidationError
from .secure_memory import secure_memzero

logger = logging.getLogger(__name__)

# Constants
STREAMING_MAGIC = b"OESC"
PAYLOAD_VERSION = 1
DEFAULT_CHUNK_SIZE = 1048576  # 1 MB
DEFAULT_STREAMING_THRESHOLD = 10485760  # 10 MB

# Algorithms that support streaming (AEAD ciphers only)
STREAMING_SUPPORTED_ALGORITHMS = {
    "aes-gcm",
    "chacha20-poly1305",
    "xchacha20-poly1305",
    "aes-gcm-siv",
    "aes-ocb3",
    "aes-siv",
    "threefish-512",
    "threefish-1024",
    "cascade",
}

# Algorithms that do NOT support streaming
STREAMING_UNSUPPORTED_ALGORITHMS = {
    "fernet",
    "camellia",
    "ml-kem-512-hybrid",
    "ml-kem-768-hybrid",
    "ml-kem-1024-hybrid",
    "kyber512-hybrid",
    "kyber768-hybrid",
    "kyber1024-hybrid",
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
}


def _get_nonce_size(algorithm: str) -> int:
    """Get the appropriate nonce size for a given algorithm.

    Args:
        algorithm: Algorithm name string.

    Returns:
        Nonce size in bytes.
    """
    nonce_sizes = {
        "aes-gcm": 12,
        "chacha20-poly1305": 12,
        "xchacha20-poly1305": 12,  # We derive 12-byte nonces for the underlying cipher
        "aes-gcm-siv": 12,
        "aes-ocb3": 12,
        "aes-siv": 16,
        "threefish-512": 32,
        "threefish-1024": 64,
    }
    return nonce_sizes.get(algorithm, 12)


def derive_chunk_nonce(nonce_prefix: bytes, chunk_index: int, nonce_size: int = 12) -> bytes:
    """Derive a unique per-chunk nonce using HKDF-SHA256.

    Each chunk gets a deterministic, unique nonce derived from a random
    prefix and its chunk index. This prevents nonce reuse even across
    files encrypted with the same key.

    Args:
        nonce_prefix: Random per-file prefix (>= 8 bytes; new files use 16).
            The prefix length is not fixed by the format - it is stored per
            file and fed to HKDF, so it may vary between files.
        chunk_index: Zero-based chunk index.
        nonce_size: Required nonce size in bytes.

    Returns:
        Derived nonce of nonce_size bytes.

    Raises:
        ValidationError: If inputs are invalid.
    """
    if not isinstance(nonce_prefix, (bytes, bytearray)):
        raise ValidationError("nonce_prefix must be bytes")
    if len(nonce_prefix) < 8:
        raise ValidationError("nonce_prefix must be at least 8 bytes")
    if chunk_index < 0:
        raise ValidationError("chunk_index must be non-negative")

    info = b"oesc-chunk-nonce:" + struct.pack(">I", chunk_index)
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=nonce_size,
        salt=nonce_prefix,
        info=info,
    )
    return hkdf.derive(nonce_prefix + struct.pack(">I", chunk_index))


def build_chunk_aad(metadata_b64: bytes, chunk_index: int, chunk_count: int) -> bytes:
    """Build per-chunk AAD that binds each chunk to its position.

    The AAD includes:
    - The full base64-encoded metadata (same as one-shot AEAD binding)
    - The chunk index (prevents reordering)
    - The total chunk count (prevents truncation)

    Args:
        metadata_b64: Base64-encoded metadata bytes.
        chunk_index: Zero-based index of this chunk.
        chunk_count: Total number of chunks.

    Returns:
        AAD bytes for this chunk.
    """
    return (
        metadata_b64 + b":" + struct.pack(">I", chunk_index) + b":" + struct.pack(">I", chunk_count)
    )


def encrypt_chunk(
    key: bytes,
    nonce: bytes,
    plaintext: bytes,
    aad: Optional[bytes],
    algorithm: str,
    xchacha_nonce_format: int = 1,
) -> bytes:
    """Encrypt a single chunk using the specified algorithm.

    Returns only the ciphertext + AEAD tag (no nonce prefix), since
    nonces are derived deterministically.

    Args:
        key: Encryption key.
        nonce: Per-chunk nonce (derived via derive_chunk_nonce).
        plaintext: Chunk data to encrypt.
        aad: Additional authenticated data.
        algorithm: Algorithm name string.
        xchacha_nonce_format: For xchacha20-poly1305, 2 selects the real
            192-bit construction (24-byte chunk nonce); 1 (default) keeps the
            legacy 12-byte chunk nonce.

    Returns:
        Ciphertext with AEAD tag appended.

    Raises:
        EncryptionError: If encryption fails.
        ValidationError: If algorithm is unsupported.
    """
    try:
        if algorithm == "aes-gcm":
            cipher = AESGCM(key)
            return cipher.encrypt(nonce, plaintext, aad)

        elif algorithm == "aes-siv":
            cipher = AESSIV(key)
            return cipher.encrypt(plaintext, [aad] if aad else None)

        elif algorithm == "chacha20-poly1305":
            cipher = ChaCha20Poly1305(key)
            return cipher.encrypt(nonce, plaintext, aad)

        elif algorithm == "xchacha20-poly1305":
            # Import from crypt_core to reuse the XChaCha20 wrapper
            from .crypt_core import XChaCha20Poly1305 as XChaCha20

            cipher = XChaCha20(key, nonce_format=xchacha_nonce_format)
            return cipher.encrypt(nonce, plaintext, aad)

        elif algorithm == "aes-gcm-siv":
            cipher = AESGCMSIV(key)
            return cipher.encrypt(nonce, plaintext, aad)

        elif algorithm == "aes-ocb3":
            cipher = AESOCB3(key)
            return cipher.encrypt(nonce, plaintext, aad)

        elif algorithm == "threefish-512":
            import threefish_native

            return threefish_native.encrypt_512(key, nonce, plaintext, aad)

        elif algorithm == "threefish-1024":
            import threefish_native

            return threefish_native.encrypt_1024(key, nonce, plaintext, aad)

        elif algorithm == "cascade":
            # Cascade is handled at StreamingEncryptor level
            raise ValidationError("Cascade encryption must be handled via StreamingEncryptor")

        else:
            raise ValidationError(f"Unsupported streaming algorithm: {algorithm}")

    except (ValidationError, AuthenticationError):
        raise
    except Exception as e:
        raise EncryptionError(f"Chunk encryption failed: {e}", original_exception=e)


def decrypt_chunk(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    aad: Optional[bytes],
    algorithm: str,
    xchacha_nonce_format: int = 1,
) -> bytes:
    """Decrypt a single chunk using the specified algorithm.

    Args:
        key: Decryption key.
        nonce: Per-chunk nonce (derived via derive_chunk_nonce).
        ciphertext: Encrypted chunk data with AEAD tag.
        aad: Additional authenticated data (must match what was used during encryption).
        algorithm: Algorithm name string.

    Returns:
        Decrypted plaintext bytes.

    Raises:
        AuthenticationError: If AEAD authentication fails.
        DecryptionError: If decryption fails for other reasons.
        ValidationError: If algorithm is unsupported.
    """
    try:
        if algorithm == "aes-gcm":
            cipher = AESGCM(key)
            return cipher.decrypt(nonce, ciphertext, aad)

        elif algorithm == "aes-siv":
            cipher = AESSIV(key)
            return cipher.decrypt(ciphertext, [aad] if aad else None)

        elif algorithm == "chacha20-poly1305":
            cipher = ChaCha20Poly1305(key)
            return cipher.decrypt(nonce, ciphertext, aad)

        elif algorithm == "xchacha20-poly1305":
            from .crypt_core import XChaCha20Poly1305 as XChaCha20

            cipher = XChaCha20(key, nonce_format=xchacha_nonce_format)
            return cipher.decrypt(nonce, ciphertext, aad)

        elif algorithm == "aes-gcm-siv":
            cipher = AESGCMSIV(key)
            return cipher.decrypt(nonce, ciphertext, aad)

        elif algorithm == "aes-ocb3":
            cipher = AESOCB3(key)
            return cipher.decrypt(nonce, ciphertext, aad)

        elif algorithm == "threefish-512":
            import threefish_native

            return threefish_native.decrypt_512(key, nonce, ciphertext, aad)

        elif algorithm == "threefish-1024":
            import threefish_native

            return threefish_native.decrypt_1024(key, nonce, ciphertext, aad)

        elif algorithm == "cascade":
            raise ValidationError("Cascade decryption must be handled via StreamingDecryptor")

        else:
            raise ValidationError(f"Unsupported streaming algorithm: {algorithm}")

    except (ValidationError, AuthenticationError):
        raise
    except InvalidTag:
        # M4 [STREAM-1]: classify by exception TYPE, not by substring. The
        # library AEADs (AES-GCM/OCB3/GCM-SIV/SIV, ChaCha20-Poly1305) raise
        # cryptography's InvalidTag, whose str() is EMPTY — the old
        # substring match misfiled these as DecryptionError, making the error
        # class depend on which cipher the file used. Uniform, layer-agnostic
        # AuthenticationError with a fixed message (no detail interpolation).
        raise AuthenticationError("Chunk authentication failed")
    except Exception as e:
        # Native backends (e.g. Threefish) surface auth failures as a
        # RuntimeError with a message rather than InvalidTag; keep a narrow
        # substring fallback so those still classify as authentication
        # failures, but do not leak the underlying detail.
        if "authentication" in str(e).lower() or "tag" in str(e).lower():
            raise AuthenticationError("Chunk authentication failed")
        raise DecryptionError("Chunk decryption failed", original_exception=e)


_STAGED_OVERWRITE_CHUNK = 1024 * 1024
_STAGED_DIR_FD_SUPPORTED = (
    os.open in os.supports_dir_fd
    and os.stat in os.supports_dir_fd
    and os.unlink in os.supports_dir_fd
    and os.rename in os.supports_dir_fd
)


def _output_is_a_stream(output_file) -> bool:
    """Whether a streamed decryption writes INTO its output instead of replacing it.

    True for the fixed stream names, for a path the command line claimed as a
    stream, and for an existing entry that is neither a regular file nor a
    directory (a FIFO, a device - also behind a link; whether it may be
    written is decided by the output writer when the data is delivered).

    Args:
        output_file: The destination of the plaintext.
    """
    from .crypt_utils import (
        OUTPUT_STREAM,
        PASSTHROUGH_OUTPUT_NAMES,
        PASSTHROUGH_OUTPUT_PREFIXES,
        output_claim,
    )

    name = os.fspath(output_file)
    if name in PASSTHROUGH_OUTPUT_NAMES or name.startswith(PASSTHROUGH_OUTPUT_PREFIXES):
        return True
    claim = output_claim(name)
    if claim is not None and claim[0] == OUTPUT_STREAM:
        return True
    try:
        entry = os.stat(name)
    except OSError:
        return False
    return not (stat.S_ISREG(entry.st_mode) or stat.S_ISDIR(entry.st_mode))


def _stream_staging_place(output_file):
    """Where the plaintext for a stream output is staged until it is verified.

    Beside the stream when its directory is the user's to write in (a FIFO in
    a working directory); otherwise - ``/dev``, ``/proc``, a directory without
    write permission - in a private directory (0700) of the temporary area.

    Args:
        output_file: The stream the plaintext goes to.

    Returns:
        ``(private_dir, staging_name)``: ``private_dir`` is None when the
        stream's own directory is used; ``staging_name`` is what the staging
        file is named after (it is never created itself).
    """
    name = os.fspath(output_file)
    directory = os.path.dirname(os.path.abspath(name))
    beside = (
        not name.startswith(("/dev/", "/proc/"))
        and not directory.startswith(("/dev", "/proc"))
        and os.access(directory, os.W_OK | os.X_OK)
    )
    if beside:
        return None, name
    private_dir = tempfile.mkdtemp(prefix="openssl_encrypt_stream_")
    return private_dir, os.path.join(private_dir, "plaintext")


def _remove_private_staging_dir(private_dir) -> None:
    """Remove the private staging directory of a stream output, if there is one."""
    if not private_dir:
        return
    try:
        os.rmdir(private_dir)
    except OSError:
        pass


def _deliver_staged_to_stream(staged, output_file) -> None:
    """Copy verified, staged plaintext into the stream it is meant for (gitlab#423).

    The stream is opened through the output writer - a device, or a FIFO of
    the user, under the claim of the run - and only now, after every check of
    the data has passed. ``/dev/stdout`` and ``/dev/stderr`` get the two
    newlines the buffered path writes there.

    Args:
        staged: The staging file, complete and closed for writing.
        output_file: The stream.

    Raises:
        DecryptionError: The staged data can no longer be read back.
        ValidationError: The writer refuses the destination.
    """
    from .crypt_utils import open_distinct_output

    source = staged.open_for_reading()
    try:
        with open_distinct_output(output_file) as out:
            while True:
                block = os.read(source, _STAGED_OVERWRITE_CHUNK)
                if not block:
                    break
                out.write(block)
            if os.fspath(output_file) in ("/dev/stdout", "/dev/stderr"):
                out.write(b"\n\n")
    finally:
        os.close(source)


class _StagedPlaintext:
    """The ``.part`` a streamed decryption writes before its data is verified.

    Discarding it (gitlab#384) overwrites the data through a descriptor of the
    very file that was written, never through its name: the name sits in the
    output directory, where another user with write access could put a
    directory, a link to somebody's file or a huge sparse file in its place.
    The name is then removed only while it still leads to that file; anything
    else found under it is left alone and reported.

    With ``dir_fd`` the file is created, renamed and removed relative to that
    directory descriptor, and ``output_file`` is taken as a name inside it.

    Args:
        output_file: The destination the verified data is renamed to.
        dir_fd: Descriptor of the directory holding the destination, or None
            to address everything by path.
    """

    def __init__(self, output_file: str, dir_fd: Optional[int] = None) -> None:
        self.output_file = output_file
        self.dir_fd = dir_fd if _STAGED_DIR_FD_SUPPORTED else None
        self.path: Optional[str] = None
        self._kept_fd: Optional[int] = None
        self._identity: Optional[Tuple[int, int]] = None
        # False on a filesystem whose inode numbers differ between two looks
        # at the same file (some FUSE mounts): the name is then trusted as in
        # releases before the identity check existed.
        self._identity_reliable = False
        # True from just before the rename: an interrupt after that point
        # must never overwrite through the kept descriptor, which may by
        # then be the installed output.
        self._installing = False
        # True when the rename found no file under the staged name.
        self._moved_away = False

    def open(self):
        """Create the staged file (0600, exclusive) and return it open for writing."""
        if self.dir_fd is None:
            out_dir = os.path.dirname(os.path.abspath(self.output_file))
            fd, self.path = tempfile.mkstemp(
                prefix=os.path.basename(self.output_file) + ".",
                suffix=".part",
                dir=out_dir,
            )
        else:
            name = f"{os.path.basename(self.output_file)}.{secrets.token_hex(8)}.part"
            flags = (
                os.O_RDWR
                | os.O_CREAT
                | os.O_EXCL
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_BINARY", 0)
            )
            fd = os.open(name, flags, 0o600, dir_fd=self.dir_fd)
            self.path = name
        try:
            st = os.fstat(fd)
            self._identity = (st.st_dev, st.st_ino)
            named = self._lstat_name()
            self._identity_reliable = (
                named is not None and (named.st_dev, named.st_ino) == self._identity
            )
        except OSError:
            self._identity_reliable = False
        try:
            # A second descriptor of the same file: the writer below is
            # closed before the data is verified, the discard needs one.
            self._kept_fd = os.dup(fd)
        except OSError:
            self._kept_fd = None
        return os.fdopen(fd, "wb")

    def open_for_reading(self) -> int:
        """A read descriptor of the very file that was written (gitlab#423).

        Taken from the descriptor kept since creation, never from the name:
        the name sits in a directory where it could have been replaced.

        Returns:
            int: A descriptor positioned at the start; the caller closes it.

        Raises:
            DecryptionError: No descriptor of the staged file is left.
        """
        if self._kept_fd is None:
            raise DecryptionError(
                "The staged output can no longer be read back; nothing was written"
            )
        source = os.dup(self._kept_fd)
        os.lseek(source, 0, os.SEEK_SET)
        return source

    def _lstat_name(self) -> Optional[os.stat_result]:
        """``lstat`` of the staged name, or None when the name is gone."""
        try:
            if self.dir_fd is None:
                return os.lstat(self.path)
            return os.stat(self.path, dir_fd=self.dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            return None

    def _close_kept(self) -> None:
        fd, self._kept_fd = self._kept_fd, None
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass

    def commit(self) -> None:
        """Rename the verified data onto the destination.

        Raises:
            DecryptionError: The staged name no longer leads to the file that
                was written (somebody replaced it), so nothing is installed.
            OSError: The rename failed. In both cases the caller discards.
        """
        if self._identity_reliable:
            # Some filesystems renumber a file after its writer is closed. If
            # our own descriptor no longer reports the identity recorded at
            # creation, the comparison says nothing about the name: rename as
            # releases before the check did, instead of refusing.
            try:
                if self._kept_fd is None:
                    self._identity_reliable = False
                else:
                    now = os.fstat(self._kept_fd)
                    if (now.st_dev, now.st_ino) != self._identity:
                        self._identity_reliable = False
            except OSError:
                self._identity_reliable = False
        if self._identity_reliable and self._still_ours() is not True:
            raise DecryptionError(
                "The staged output was replaced during decryption; nothing was written"
            )
        if not self._identity_reliable:
            # Without a usable identity the name is all there is, but it is
            # never taken for ours unless a regular file sits under it: a
            # link or directory put there is not renamed onto the output
            # (gitlab#405).
            refusal = "The staged output was replaced during decryption; nothing was written"
            try:
                named = self._lstat_name()
            except OSError:
                # the name could not be looked at: it is not known to be
                # gone, so the ordinary discard applies
                raise DecryptionError(refusal) from None
            if named is None:
                self._moved_away = True
                raise DecryptionError(refusal)
            if not stat.S_ISREG(named.st_mode):
                raise DecryptionError(refusal)
            if self._kept_fd is not None:
                # What can still be compared without an identity: the file
                # under the name has the size of the one that was written
                # and no second name.
                try:
                    kept_size: Optional[int] = os.fstat(self._kept_fd).st_size
                except OSError:
                    kept_size = None
                if kept_size is not None and (named.st_size != kept_size or named.st_nlink > 1):
                    raise DecryptionError(refusal)
        if os.name != "posix" and self._kept_fd is not None:
            # an open second handle blocks the rename there
            self._close_kept()
        self._installing = True
        try:
            if self.dir_fd is None:
                os.replace(self.path, self.output_file)
            else:
                os.replace(
                    self.path,
                    os.path.basename(self.output_file),
                    src_dir_fd=self.dir_fd,
                    dst_dir_fd=self.dir_fd,
                )
        except FileNotFoundError:
            # Nothing was renamed: the staged file is no longer under its
            # name. discard() reports where that leaves the data.
            self._moved_away = True
            raise
        except OSError:
            # With a usable identity discard() finds out itself whether the
            # staged file became the output. Without one: an error does not
            # prove that nothing was renamed (a network filesystem may
            # report one after the server did it). Only a regular file still
            # under the staged name shows that the rename did not happen;
            # that file is then discarded as after any other failure. In
            # every other case nothing is overwritten through the
            # descriptor, which may be the installed output by now.
            if not self._identity_reliable:
                try:
                    still = self._lstat_name()
                except OSError:
                    still = None
                if still is None or not stat.S_ISREG(still.st_mode):
                    self._moved_away = True
                elif not self._output_may_be_the_result():
                    self._installing = False
                # else: a file of the written size is under the output name
                # as well; discard() leaves the staged name and reports it
            raise
        self.path = None
        self._close_kept()

    def _overwrite(self) -> bool:
        """Overwrite what was written, through the kept descriptor.

        Returns:
            True when the data was overwritten completely, False when there
            is no descriptor to do it through or the overwrite did not finish.
        """
        fd = self._kept_fd
        if fd is None:
            return False
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return False
            zeros = bytes(_STAGED_OVERWRITE_CHUNK)
            positional = hasattr(os, "pwrite")
            offset = 0
            if not positional:
                os.lseek(fd, 0, os.SEEK_SET)
            while offset < st.st_size:
                count = min(_STAGED_OVERWRITE_CHUNK, st.st_size - offset)
                if positional:
                    written = os.pwrite(fd, zeros[:count], offset)
                else:
                    written = os.write(fd, zeros[:count])
                if written <= 0:
                    return False
                offset += written
            os.fsync(fd)
            return True
        except BaseException:  # nosec B110
            # An interrupt or I/O error during the overwrite must neither
            # replace the error being reported nor keep the name on disk.
            return False

    def _still_ours(self) -> Optional[bool]:
        """Whether the name still leads to the staged file (None: the name is gone)."""
        try:
            st = self._lstat_name()
        except OSError:
            return False
        if st is None:
            return None
        if not self._identity_reliable:
            # No stable identity on this filesystem: a regular file under the
            # name is taken for ours, as before the check existed.
            return stat.S_ISREG(st.st_mode)
        return self._identity is not None and (st.st_dev, st.st_ino) == self._identity

    def _kept_is_output(self) -> Optional[bool]:
        """Whether the kept descriptor is the file now under the output name.

        Returns:
            True or False when both could be looked at, None when that cannot
            be told (no descriptor, an error, or no usable file identity).
        """
        fd = self._kept_fd
        if fd is None:
            return None
        try:
            kept = os.fstat(fd)
            if self.dir_fd is None:
                out = os.lstat(self.output_file)
            else:
                out = os.stat(
                    os.path.basename(self.output_file),
                    dir_fd=self.dir_fd,
                    follow_symlinks=False,
                )
        except FileNotFoundError:
            return False
        except (OSError, ValueError):
            return None
        return (kept.st_dev, kept.st_ino) == (out.st_dev, out.st_ino)

    def _warn_moved_away(self, proven_not_installed: bool = False) -> None:
        """Say that the staged file left its name before it could be installed.

        Args:
            proven_not_installed: The file under the output name is known not
                to be the staged one, so the user is not sent to check it.
        """
        from .crypt_utils import eprint, sanitize_for_display

        shown = sanitize_for_display(os.path.basename(self.path) if self.path else "file")
        if not proven_not_installed and self._installing and self._output_may_be_the_result():
            target = sanitize_for_display(os.path.basename(self.output_file))
            eprint(
                f"Warning: the staged output {shown} is no longer under its name and it is "
                f"uncertain whether it was installed; check the output file {target}."
            )
            return
        eprint(
            f"Warning: the staged output {shown} was moved away during "
            "decryption and could not be installed; a copy of the decrypted data may remain "
            "under another name."
        )

    def _output_may_be_the_result(self) -> bool:
        """Whether a regular file of the written size sits under the output name."""
        fd = self._kept_fd
        if fd is None:
            return False
        try:
            kept = os.fstat(fd)
            if self.dir_fd is None:
                out = os.lstat(self.output_file)
            else:
                out = os.stat(
                    os.path.basename(self.output_file),
                    dir_fd=self.dir_fd,
                    follow_symlinks=False,
                )
        except (OSError, ValueError):
            return False
        return stat.S_ISREG(out.st_mode) and out.st_size == kept.st_size

    def discard(self) -> None:
        """Overwrite and remove the staged file; never raises.

        A warning is printed whenever something is left under the name,
        whatever the ``quiet`` setting of the run.
        """
        path = self.path
        if path is None:
            return
        if self._moved_away:
            # Nothing was found under the staged name, so nothing was
            # installed by this run, yet the data exists wherever the file
            # was moved to. It is overwritten through the descriptor where
            # that is certain not to be the output: before any rename was
            # tried, or when the two can be told apart. Otherwise it is left
            # and reported (gitlab#405).
            try:
                proven = self._identity_reliable and self._kept_is_output() is False
                certain = not self._installing or proven
                if not (certain and self._overwrite()):
                    self._warn_moved_away(proven_not_installed=proven)
            except BaseException:  # nosec B110
                pass
            self.path = None
            self._close_kept()
            return
        if self._installing:
            # Interrupted in or right after the rename. If the staged name is
            # gone the data IS the output now; if its state cannot be told,
            # an overwrite could hit the installed output. Only a name that
            # is still there and provably still ours is discarded as usual:
            # that needs a usable file identity (a regular file somebody put
            # under the name proves nothing), and the kept descriptor must
            # not be the file now under the output name (gitlab#405).
            try:
                named = self._still_ours()
                if named is True and (
                    not self._identity_reliable
                    # without a descriptor nothing can be overwritten at all
                    or (self._kept_fd is not None and self._kept_is_output() is not False)
                ):
                    named = False
            except BaseException:  # nosec B110
                named = False
            if named is not True:
                try:
                    if named is None:
                        # Gone from its name. Where that can be told and the
                        # file is not the output either, it was moved
                        # somewhere else: say so, and leave it.
                        if self._identity_reliable and self._kept_is_output() is False:
                            self._warn_moved_away(proven_not_installed=True)
                    else:
                        from .crypt_utils import eprint, sanitize_for_display

                        shown = sanitize_for_display(os.path.basename(path))
                        eprint(
                            f"Warning: the staged output {shown} of the interrupted "
                            "decryption could not be checked and was left in place."
                        )
                except BaseException:  # nosec B110
                    pass
                self.path = None
                self._close_kept()
                return
        try:
            overwritten = self._overwrite()
            ours = self._still_ours()
            problem = None
            if os.name != "posix":
                # an open second handle blocks the removal there
                self._close_kept()
            if ours is False:
                problem = "was replaced by something else during decryption and was left in place"
            elif ours:
                try:
                    if self.dir_fd is None:
                        os.unlink(path)
                    else:
                        os.unlink(path, dir_fd=self.dir_fd)
                except OSError:
                    problem = "could not be removed; it may hold unverified decrypted data"
                else:
                    if not overwritten:
                        problem = "was removed without being overwritten first"
            elif not overwritten:
                problem = (
                    "was moved away during decryption; a copy of the decrypted data may "
                    "remain under another name"
                )
            if problem is not None:
                from .crypt_utils import eprint, sanitize_for_display

                shown = path if self.dir_fd is None else os.path.basename(path)
                eprint(f"Warning: the staged output {sanitize_for_display(shown)} {problem}")
        except Exception:  # nosec B110 - the caller is already reporting an error
            pass
        finally:
            self.path = None
            self._close_kept()


def should_use_streaming(
    file_size: int,
    algorithm: str,
    threshold: int = DEFAULT_STREAMING_THRESHOLD,
    no_streaming: bool = False,
    input_is_bytes: bool = False,
) -> bool:
    """Determine whether to use streaming mode for encryption.

    Args:
        file_size: Size of the input file in bytes.
        algorithm: Algorithm name string.
        threshold: File size threshold for streaming (default: 10 MB).
        no_streaming: If True, always returns False (user disabled streaming).
        input_is_bytes: If True, input is in-memory bytes (no streaming).

    Returns:
        True if streaming should be used.
    """
    if no_streaming:
        return False
    if input_is_bytes:
        return False
    if algorithm in STREAMING_UNSUPPORTED_ALGORITHMS:
        return False
    if algorithm not in STREAMING_SUPPORTED_ALGORITHMS:
        return False
    return file_size >= threshold


def calculate_hash_streaming(file_path: str, chunk_size: int = DEFAULT_CHUNK_SIZE) -> str:
    """Calculate SHA-256 hash of a file using streaming reads.

    This avoids loading the entire file into memory.

    Args:
        file_path: Path to the file to hash.
        chunk_size: Read buffer size in bytes.

    Returns:
        Hexadecimal SHA-256 hash string.

    Raises:
        ValidationError: If file_path is invalid.
    """
    if not file_path or not isinstance(file_path, str):
        raise ValidationError("file_path must be a non-empty string")

    hasher = hashlib.sha256()
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


class StreamingEncryptor:
    """Two-pass streaming encryptor for large files.

    Pass 1: Hash the entire file (streaming SHA-256).
    Pass 2: Encrypt the file chunk by chunk.

    The output format is:
        base64(JSON_metadata) : OESC <payload_version:u32le> [chunks...] <chunk_count:u32le> <hmac:32B>

    Each chunk in the payload:
        [chunk_index: u32le] [ciphertext_len: u32le] [ciphertext + AEAD tag]
    """

    def __init__(
        self,
        key: bytes,
        algorithm: str,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        cascade_encryptor=None,
        cascade_salt: Optional[bytes] = None,
        format_version: Optional[int] = None,
        xchacha_nonce_format: int = 1,
    ):
        """Initialize the streaming encryptor.

        Args:
            key: Encryption key.
            algorithm: Algorithm name string.
            chunk_size: Size of each plaintext chunk in bytes.
            cascade_encryptor: CascadeEncryption instance for cascade mode.
            cascade_salt: Salt for cascade key derivation.
            format_version: File format version. For v12+, HMAC key uses HKDF.
            xchacha_nonce_format: 2 = real 192-bit XChaCha per-chunk nonces
                (24-byte, 1.5+); 1 = legacy 12-byte chunk nonces.
        """
        self.key = key
        self.algorithm = algorithm
        self.chunk_size = chunk_size
        self.cascade_encryptor = cascade_encryptor
        self.cascade_salt = cascade_salt
        self.format_version = format_version
        self.xchacha_nonce_format = xchacha_nonce_format
        # 128-bit per-file random prefix (#95). The per-chunk nonce is HKDF
        # derived from this prefix (see derive_chunk_nonce), which is stored
        # per-file in the metadata, so widening 64 -> 128 bits is backward
        # compatible: older 8-byte-prefix files still decrypt and no format
        # version change is needed.
        self.nonce_prefix = secrets.token_bytes(16)
        # Real 192-bit XChaCha uses a full 24-byte per-chunk nonce; everything
        # else (including legacy xchacha) keeps the historical sizes.
        if algorithm == "xchacha20-poly1305" and xchacha_nonce_format == 2:
            self.nonce_size = 24
        else:
            self.nonce_size = _get_nonce_size(algorithm)

    def _derive_hmac_key(self) -> bytearray:
        """Derive the HMAC key for trailer authentication.

        For format_version >= 12, uses HKDF with domain separation.
        For legacy formats, uses SHA-256(key || constant).

        Returns:
            32-byte HMAC key as bytearray (mutable so caller can secure_memzero it)
        """
        if self.format_version is not None and self.format_version >= 12:
            return bytearray(
                HKDF(
                    algorithm=hashes.SHA256(),
                    length=32,
                    salt=None,
                    info=b"openssl_encrypt-streaming-hmac-key",
                ).derive(self.key)
            )
        else:
            return bytearray(hashlib.sha256(self.key + b"oesc-trailer-hmac").digest())

    def hash_file(self, file_path: str) -> str:
        """Pass 1: Compute streaming SHA-256 hash.

        Args:
            file_path: Path to the input file.

        Returns:
            Hexadecimal SHA-256 hash of the file.
        """
        return calculate_hash_streaming(file_path, self.chunk_size)

    def encrypt_file(
        self,
        input_file: str,
        output_file: str,
        metadata_b64: bytes,
        chunk_count: int,
        quiet: bool = False,
        progress_callback: Optional[Callable[[int, int], None]] = None,
        bulk_aad: Optional[bytes] = None,
        hidden_header: bool = False,
        hidden_salt: Optional[bytes] = None,
        hidden_second_password: Optional[bytes] = None,
    ) -> bool:
        """Pass 2: Encrypt file chunk by chunk, writing streaming output.

        The output format is:
            metadata_b64 : OESC <payload_version:u32le> [chunks...] <chunk_count:u32le> <hmac:32B>

        Args:
            input_file: Path to the plaintext file.
            output_file: Path for the encrypted output file.
            metadata_b64: Base64-encoded metadata (written to the file header).
            chunk_count: Pre-calculated total number of chunks.
            quiet: Suppress progress output.
            progress_callback: Optional callback(chunk_index, chunk_count).
            bulk_aad: Optional override for the per-chunk AAD prefix. When None
                (default), the full ``metadata_b64`` is bound (legacy/non-envelope
                behavior). Envelope files pass the stable-subset ``envelope_aad``
                so the bulk ciphertext survives a rekey that changes KEK-gating
                metadata. The file header always stores the full ``metadata_b64``.

        Returns:
            True on success.

        Raises:
            EncryptionError: If encryption fails.
        """
        # Per-chunk AAD prefix: envelope files bind a stable subset; everything
        # else binds the full metadata. The header still stores full metadata.
        aad_prefix = bulk_aad if bulk_aad is not None else metadata_b64

        # Collect all chunk tags for the trailer HMAC
        chunk_tags: List[bytes] = []

        # gitlab#423: the ciphertext destination is opened like every other
        # distinct output (no link followed, an existing file only if it is
        # the user's own, mode set through the descriptor)
        from .crypt_utils import open_distinct_output

        with open(input_file, "rb") as fin, open_distinct_output(output_file) as fout:
            # Write the header framing: hidden whitened header, or legacy
            # metadata + colon separator.
            if hidden_header:
                from .hidden_header import wrap_hidden

                header_prefix = wrap_hidden(
                    base64.b64decode(metadata_b64),
                    b"",
                    hidden_salt,
                    second_password=hidden_second_password,
                )
                fout.write(header_prefix)
            else:
                fout.write(metadata_b64)
                fout.write(b":")

            # Write magic + payload version
            fout.write(STREAMING_MAGIC)
            fout.write(struct.pack("<I", PAYLOAD_VERSION))

            chunk_index = 0
            while True:
                plaintext = fin.read(self.chunk_size)
                if not plaintext:
                    break

                # Derive per-chunk nonce
                nonce = derive_chunk_nonce(self.nonce_prefix, chunk_index, self.nonce_size)

                # Build per-chunk AAD
                aad = build_chunk_aad(aad_prefix, chunk_index, chunk_count)

                # Encrypt the chunk
                if self.algorithm == "cascade" and self.cascade_encryptor:
                    ciphertext = self.cascade_encryptor.encrypt(
                        plaintext,
                        self.key,
                        self.cascade_salt,
                        associated_data=aad,
                        chunk_nonce=nonce,
                    )
                else:
                    ciphertext = encrypt_chunk(
                        self.key,
                        nonce,
                        plaintext,
                        aad,
                        self.algorithm,
                        xchacha_nonce_format=self.xchacha_nonce_format,
                    )

                # Collect tag material (last 16 bytes of ciphertext for HMAC)
                tag_material = ciphertext[-16:] if len(ciphertext) >= 16 else ciphertext
                chunk_tags.append(tag_material)

                # Write chunk: [index:u32le] [ciphertext_len:u32le] [ciphertext]
                fout.write(struct.pack("<I", chunk_index))
                fout.write(struct.pack("<I", len(ciphertext)))
                fout.write(ciphertext)

                if progress_callback:
                    progress_callback(chunk_index, chunk_count)

                chunk_index += 1

            if chunk_index != chunk_count:
                raise EncryptionError(
                    f"Chunk count mismatch: expected {chunk_count}, wrote {chunk_index}"
                )

            # Write trailer: chunk_count + HMAC commitment
            fout.write(struct.pack("<I", chunk_count))

            # HMAC-SHA256 over concatenation of all chunk tags
            hmac_key = self._derive_hmac_key()
            try:
                tag_concatenation = b"".join(chunk_tags)
                trailer_hmac = hmac_module.new(hmac_key, tag_concatenation, hashlib.sha256).digest()
                fout.write(trailer_hmac)
            finally:
                secure_memzero(hmac_key)

        return True

    def get_chunk_count(self, file_size: int) -> int:
        """Calculate the number of chunks for a given file size.

        Args:
            file_size: Size of the input file in bytes.

        Returns:
            Number of chunks (at least 1 for non-empty files).
        """
        if file_size == 0:
            return 0
        return (file_size + self.chunk_size - 1) // self.chunk_size


class StreamingDecryptor:
    """Streaming decryptor for chunked encrypted files (format v12).

    Reads and decrypts chunks sequentially, verifying per-chunk AAD
    and the global trailer HMAC.
    """

    def __init__(
        self,
        key: bytes,
        algorithm: str,
        nonce_prefix: bytes,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        cascade_decryptor=None,
        cascade_salt: Optional[bytes] = None,
        format_version: Optional[int] = None,
        xchacha_nonce_format: int = 1,
    ):
        """Initialize the streaming decryptor.

        Args:
            key: Decryption key.
            algorithm: Algorithm name string.
            nonce_prefix: The nonce prefix from metadata.
            chunk_size: Expected chunk size (from metadata).
            cascade_decryptor: CascadeEncryption instance for cascade mode.
            cascade_salt: Salt for cascade key derivation.
            format_version: File format version. For v12+, HMAC key uses HKDF.
            xchacha_nonce_format: 2 = real 192-bit XChaCha per-chunk nonces
                (24-byte, 1.5+); 1 = legacy 12-byte chunk nonces. Must match the
                file's ``encryption.xchacha_nonce_format`` (absent => 1).
        """
        self.key = key
        self.algorithm = algorithm
        self.nonce_prefix = nonce_prefix
        self.chunk_size = chunk_size
        self.xchacha_nonce_format = xchacha_nonce_format
        if algorithm == "xchacha20-poly1305" and xchacha_nonce_format == 2:
            self.nonce_size = 24
        else:
            self.nonce_size = _get_nonce_size(algorithm)
        self.cascade_decryptor = cascade_decryptor
        self.cascade_salt = cascade_salt
        self.format_version = format_version

    def _derive_hmac_key(self) -> bytearray:
        """Derive the HMAC key for trailer authentication.

        For format_version >= 12, uses HKDF with domain separation.
        For legacy formats, uses SHA-256(key || constant).

        Returns:
            32-byte HMAC key as bytearray (mutable so caller can secure_memzero it)
        """
        if self.format_version is not None and self.format_version >= 12:
            return bytearray(
                HKDF(
                    algorithm=hashes.SHA256(),
                    length=32,
                    salt=None,
                    info=b"openssl_encrypt-streaming-hmac-key",
                ).derive(self.key)
            )
        else:
            return bytearray(hashlib.sha256(self.key + b"oesc-trailer-hmac").digest())

    # Maximum allowed ciphertext per chunk: chunk_size + generous AEAD overhead.
    # Prevents memory exhaustion from a crafted ciphertext_len field.
    _MAX_CHUNK_OVERHEAD = 1024  # AEAD tag + padding headroom
    _MAX_METADATA_SCAN = 4 * 1024 * 1024  # colon-scan cap when metadata length unknown (#72)

    def decrypt_file(
        self,
        input_file: str,
        output_file: Optional[str],
        metadata_b64: bytes,
        expected_chunk_count: int,
        original_hash: Optional[str] = None,
        quiet: bool = False,
        progress_callback: Optional[Callable[[int, int], None]] = None,
        bulk_aad: Optional[bytes] = None,
        payload_start_override: Optional[int] = None,
    ) -> Union[bool, bytes]:
        """Decrypt a streaming-format file chunk by chunk.

        Reads the file incrementally so memory usage stays bounded
        regardless of file size.

        Args:
            input_file: Path to the encrypted file.
            output_file: Path for decrypted output (None for in-memory return).
            metadata_b64: Base64-encoded metadata (file header; default AAD prefix).
            expected_chunk_count: Expected chunk count from metadata.
            original_hash: Expected SHA-256 hash of the original file (if available).
            quiet: Suppress progress output.
            progress_callback: Optional callback(chunk_index, chunk_count).
            bulk_aad: Optional override for the per-chunk AAD prefix; must mirror
                the value used at encryption time. Envelope files pass the
                stable-subset ``envelope_aad``; None (default) binds the full
                ``metadata_b64`` as before.

        Returns:
            True on success (when output_file specified), or decrypted bytes.

        Raises:
            AuthenticationError: If chunk authentication or trailer HMAC fails.
            DecryptionError: If decryption fails.
        """
        # Per-chunk AAD prefix must match the encryptor (see encrypt_file).
        aad_prefix = bulk_aad if bulk_aad is not None else metadata_b64
        max_ciphertext_len = self.chunk_size + self._MAX_CHUNK_OVERHEAD
        chunk_index = 0

        with open(input_file, "rb") as fin:
            if payload_start_override is not None:
                # Hidden-header files have no colon separator; the caller already
                # peeled the whitened header and supplies the body offset.
                payload_start = payload_start_override
            else:
                # --- Locate the colon separator (metadata : payload) ---
                # The on-disk format is `metadata_b64 + b":" + payload` and base64
                # never contains ':', so the separator is at exactly
                # len(metadata_b64). Bound the scan to that (with slack) so a
                # crafted file whose first ':' is far in (or absent) is rejected
                # quickly instead of being read into memory -- a pre-auth OOM DoS
                # (#72). Falls back to a fixed cap if the caller passed no metadata.
                scan_limit = (len(metadata_b64) + 1) if metadata_b64 else self._MAX_METADATA_SCAN
                colon_pos = -1
                search_buf = b""
                while True:
                    block = fin.read(8192)
                    if not block:
                        break
                    search_buf += block
                    idx = search_buf.find(b":")
                    if idx != -1:
                        colon_pos = idx
                        break
                    if len(search_buf) > scan_limit:
                        break  # separator not where it must be -> invalid/tampered
                if colon_pos == -1:
                    raise DecryptionError("Invalid streaming file: no metadata separator found")

                payload_start = colon_pos + 1

            # --- Read and verify header (magic + version = 8 bytes) ---
            fin.seek(payload_start)
            header = fin.read(8)
            if len(header) < 8:
                raise DecryptionError("Invalid streaming payload: file too short")

            if header[:4] != STREAMING_MAGIC:
                raise DecryptionError("Invalid streaming payload: missing OESC magic")

            payload_version = struct.unpack("<I", header[4:8])[0]
            if payload_version != PAYLOAD_VERSION:
                raise DecryptionError(f"Unsupported streaming payload version: {payload_version}")

            # --- Read trailer (last 36 bytes of file) ---
            file_size = fin.seek(0, 2)  # seek to end
            payload_len = file_size - payload_start
            if payload_len < 8 + 36:
                raise DecryptionError("Streaming payload too short for header + trailer")

            trailer_offset = file_size - 36
            fin.seek(trailer_offset)
            trailer_data = fin.read(36)
            trailer_chunk_count = struct.unpack("<I", trailer_data[:4])[0]
            trailer_hmac = trailer_data[4:]

            if trailer_chunk_count != expected_chunk_count:
                raise AuthenticationError(
                    f"Chunk count mismatch: metadata says {expected_chunk_count}, "
                    f"trailer says {trailer_chunk_count}"
                )

            # --- Stream through chunks ---
            chunks_end = trailer_offset  # byte offset where chunks end
            fin.seek(payload_start + 8)  # position after header

            chunk_tags: List[bytes] = []
            hash_ctx = hashlib.sha256() if original_hash else None

            # For in-memory return when output_file is None
            decrypted_chunks: Optional[List[bytes]] = [] if output_file is None else None
            fout = None
            staged: Optional[_StagedPlaintext] = None
            stream_output = False
            private_dir: Optional[str] = None
            try:
                if output_file is not None:
                    # Stage plaintext to a temp file in the destination
                    # directory and only rename it into place after the
                    # trailer HMAC verifies (#96). Writing directly to the
                    # destination let concurrent readers observe partial
                    # plaintext, left partial output behind on mid-stream
                    # failures, and destroyed any pre-existing file at the
                    # destination even when verification failed.
                    # gitlab#423: a FIFO, a device or a stream name is not
                    # replaced by a file - the verified plaintext is copied
                    # into it afterwards (see _stream_staging_place).
                    stream_output = _output_is_a_stream(output_file)
                    if stream_output:
                        private_dir, staging_name = _stream_staging_place(output_file)
                        staged = _StagedPlaintext(staging_name)
                    else:
                        staged = _StagedPlaintext(output_file)
                    fout = staged.open()

                while fin.tell() < chunks_end:
                    # Read chunk header (8 bytes)
                    chunk_hdr = fin.read(8)
                    if len(chunk_hdr) < 8:
                        raise DecryptionError("Truncated chunk header")

                    stored_index = struct.unpack("<I", chunk_hdr[:4])[0]
                    ciphertext_len = struct.unpack("<I", chunk_hdr[4:8])[0]

                    if stored_index != chunk_index:
                        raise AuthenticationError(
                            f"Chunk index mismatch: expected {chunk_index}, got {stored_index}"
                        )

                    # Validate chunk size to prevent memory exhaustion
                    if ciphertext_len > max_ciphertext_len:
                        raise DecryptionError(
                            f"Chunk {chunk_index} ciphertext length {ciphertext_len} exceeds "
                            f"maximum allowed {max_ciphertext_len}"
                        )

                    if fin.tell() + ciphertext_len > chunks_end:
                        raise DecryptionError(
                            f"Chunk {chunk_index} ciphertext extends beyond payload"
                        )

                    ciphertext = fin.read(ciphertext_len)
                    if len(ciphertext) != ciphertext_len:
                        raise DecryptionError(f"Chunk {chunk_index} read truncated")

                    # Collect tag material for HMAC verification
                    tag_material = ciphertext[-16:] if len(ciphertext) >= 16 else ciphertext
                    chunk_tags.append(tag_material)

                    # Derive per-chunk nonce
                    nonce = derive_chunk_nonce(self.nonce_prefix, chunk_index, self.nonce_size)

                    # Build per-chunk AAD
                    aad = build_chunk_aad(aad_prefix, chunk_index, expected_chunk_count)

                    # Decrypt the chunk
                    if self.algorithm == "cascade" and self.cascade_decryptor:
                        plaintext = self.cascade_decryptor.decrypt(
                            ciphertext,
                            self.key,
                            self.cascade_salt,
                            associated_data=aad,
                            chunk_nonce=nonce,
                        )
                    else:
                        plaintext = decrypt_chunk(
                            self.key,
                            nonce,
                            ciphertext,
                            aad,
                            self.algorithm,
                            xchacha_nonce_format=self.xchacha_nonce_format,
                        )

                    # Write / collect plaintext
                    if fout is not None:
                        fout.write(plaintext)
                    else:
                        decrypted_chunks.append(plaintext)

                    if hash_ctx is not None:
                        hash_ctx.update(plaintext)

                    if progress_callback:
                        progress_callback(chunk_index, expected_chunk_count)

                    chunk_index += 1

                if fout is not None:
                    # Closed here, inside the try: a final flush that fails
                    # (disk full) must discard the staged data like any other
                    # mid-stream failure (gitlab#384).
                    closing, fout = fout, None
                    closing.close()

            except BaseException:
                # Mid-stream failure: discard the staged output so no
                # partial plaintext is left behind (#96)
                if fout is not None:
                    try:
                        fout.close()
                    except Exception:  # nosec B110 - the staged data is discarded anyway
                        pass
                    fout = None
                if staged is not None:
                    # gitlab#384: overwritten through its own descriptor,
                    # then removed if the name is still that file
                    staged.discard()
                raise
            finally:
                if fout is not None:
                    fout.close()

        # gitlab#384: from here to the rename every failure - a check that
        # does not hold, an interrupt, a rename that fails - discards the
        # staged data instead of leaving it under its name.
        try:

            def _discard_staged_output() -> None:
                if staged is not None:
                    staged.discard()

            if chunk_index != expected_chunk_count:
                _discard_staged_output()
                raise AuthenticationError(
                    f"Decrypted {chunk_index} chunks, expected {expected_chunk_count}"
                )

            # Verify trailer HMAC
            hmac_key = self._derive_hmac_key()
            try:
                tag_concatenation = b"".join(chunk_tags)
                computed_hmac = hmac_module.new(
                    hmac_key, tag_concatenation, hashlib.sha256
                ).digest()
            finally:
                secure_memzero(hmac_key)

            if not hmac_module.compare_digest(computed_hmac, trailer_hmac):
                # Discard the staged, unverified output (#96)
                _discard_staged_output()
                raise AuthenticationError(
                    "Trailer HMAC verification failed: file integrity compromised"
                )

            # Verify original hash if provided
            if original_hash:
                if hash_ctx is not None:
                    computed_hash = hash_ctx.hexdigest()
                else:
                    full_plaintext = b"".join(decrypted_chunks) if decrypted_chunks else b""
                    computed_hash = hashlib.sha256(full_plaintext).hexdigest()
                if computed_hash != original_hash:
                    _discard_staged_output()
                    raise AuthenticationError("Original content hash mismatch after decryption")

            # Return result
            if output_file is None:
                return b"".join(decrypted_chunks) if decrypted_chunks else b""

            # All verifications passed.
            if stream_output:
                # The output is a stream: the verified plaintext is copied into
                # it and the staging file is overwritten and removed. Renaming
                # the staging file onto the name put a regular plaintext file
                # on disk where the user's FIFO had been (gitlab#423).
                _deliver_staged_to_stream(staged, output_file)
                staged.discard()
                _remove_private_staging_dir(private_dir)
            else:
                # Move the staged output into place atomically (same
                # directory, so same filesystem)
                staged.commit()
        except BaseException:
            if staged is not None and staged.path is not None:
                staged.discard()
            _remove_private_staging_dir(private_dir)
            raise
        return True


def parse_size_string(size_str: str) -> int:
    """Parse a human-readable size string (e.g., '1M', '512K', '4M') to bytes.

    Args:
        size_str: Size string with optional K/M/G suffix.

    Returns:
        Size in bytes.

    Raises:
        ValueError: If the format is invalid.
    """
    size_str = size_str.strip().upper()
    multipliers = {"K": 1024, "M": 1024 * 1024, "G": 1024 * 1024 * 1024}

    if size_str[-1] in multipliers:
        try:
            return int(size_str[:-1]) * multipliers[size_str[-1]]
        except ValueError:
            raise ValueError(f"Invalid size format: {size_str}")
    else:
        try:
            return int(size_str)
        except ValueError:
            raise ValueError(f"Invalid size format: {size_str}")
