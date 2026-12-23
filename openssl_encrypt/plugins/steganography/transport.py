#!/usr/bin/env python3
"""
Steganography Transport Layer

This module provides a simple transport interface for integrating steganography
with the existing encrypt/decrypt workflow. It acts as a transport layer that
can replace file I/O operations.
"""

import logging
import os
import stat
import tempfile
from typing import Optional

from .core import CapacityError, CoverMediaError, SteganographyConfig, SteganographyError
from .formats.flac import FLACSteganography
from .formats.image import AdaptiveLSBStego, LSBImageStego
from .formats.jpeg import JPEGSteganography
from .formats.mp3 import MP3Steganography
from .formats.tiff import TIFFSteganography
from .formats.wav import WAVSteganography
from .formats.webp import WEBPSteganography

# Set up module logger
logger = logging.getLogger(__name__)


class SteganographyTransport:
    """
    Simple transport layer for steganography operations

    This class provides a clean interface for hiding encrypted data in images
    and extracting it back, without the steganography code needing to know
    about encryption details.
    """

    def __init__(
        self,
        method: str = "lsb",
        bits_per_channel: int = 1,
        password: Optional[str] = None,
        **options,
    ):
        """
        Initialize steganography transport

        Args:
            method: Steganographic method ('lsb', 'adaptive', 'f5', 'outguess')
            bits_per_channel: LSB bits per color channel (1-3) for non-JPEG/TIFF methods
            password: Optional password for pixel randomization
            **options: Additional steganography options
        """
        self.method = method
        self.bits_per_channel = bits_per_channel
        self.password = password
        self.options = options

        # Create configuration
        self.config = SteganographyConfig()
        self.config.randomize_pixel_order = options.get("randomize_pixels", False)
        self.config.enable_decoy_data = options.get("decoy_data", False)
        self.config.preserve_statistics = options.get("preserve_stats", True)
        self.config.max_bits_per_sample = bits_per_channel

        # Steganography instance will be created dynamically based on image format
        self.stego = None

    def _detect_media_format(self, media_data: bytes) -> str:
        """Detect media format from data (images and audio)"""

        # Image formats
        if media_data.startswith(b"\xff\xd8\xff"):
            return "JPEG"
        elif media_data.startswith(b"\x89PNG"):
            return "PNG"
        elif media_data.startswith(b"BM"):
            return "BMP"
        elif media_data.startswith((b"II*\x00", b"MM\x00*")):
            return "TIFF"
        elif media_data.startswith(b"RIFF") and media_data[8:12] == b"WEBP":
            return "WEBP"
        # Audio formats
        elif media_data.startswith(b"RIFF") and media_data[8:12] == b"WAVE":
            return "WAV"
        elif media_data.startswith(b"fLaC"):
            return "FLAC"
        elif len(media_data) >= 4 and media_data[0] == 0xFF and (media_data[1] & 0xE0) == 0xE0:
            # MP3 frame sync pattern (11111111 111xxxxx)
            return "MP3"
        elif media_data.startswith(b"ID3"):
            # MP3 with ID3v2 tag
            return "MP3"
        else:
            # Try to detect via PIL for images
            try:
                import io

                from PIL import Image

                image = Image.open(io.BytesIO(media_data))
                detected_format = image.format or "UNKNOWN"
                # Block disabled formats
                if detected_format == "WEBP":
                    return "UNKNOWN"  # WEBP is disabled
                return detected_format
            except Exception:
                return "UNKNOWN"

    def _create_stego_instance(self, media_format: str):
        """Create appropriate steganography instance based on format"""
        if media_format in ["JPEG", "JPG"]:
            # JPEG methods
            if self.method in ["f5", "outguess"]:
                self.stego = JPEGSteganography(
                    password=self.password,
                    security_level=2,
                    quality_factor=self.options.get("jpeg_quality", 85),
                    dct_method=self.method,
                    config=self.config,
                )
            else:
                # Default to basic JPEG method for lsb/adaptive
                self.stego = JPEGSteganography(
                    password=self.password,
                    security_level=1,
                    quality_factor=self.options.get("jpeg_quality", 85),
                    dct_method="basic",
                    config=self.config,
                )
        elif media_format in ["TIFF", "TIF"]:
            # TIFF methods
            self.stego = TIFFSteganography(
                password=self.password,
                security_level=2 if self.method == "adaptive" else 1,
                bits_per_channel=self.bits_per_channel,
                config=self.config,
            )
        elif media_format == "WEBP":
            # WEBP methods (fixed in v1.3.0)
            self.stego = WEBPSteganography(
                password=self.password,
                security_level=2 if self.method == "adaptive" else 1,
                bits_per_channel=self.bits_per_channel,
                force_lossless=self.options.get(
                    "force_lossless", True
                ),  # Recommended for reliability
                config=self.config,
            )
        elif media_format == "WAV":
            # WAV audio methods
            self.stego = WAVSteganography(
                password=self.password,
                security_level=2 if self.method == "adaptive" else 1,
                bits_per_sample=self.options.get("bits_per_sample", self.bits_per_channel),
                config=self.config,
            )
        elif media_format == "FLAC":
            # FLAC audio methods
            self.stego = FLACSteganography(
                password=self.password,
                security_level=2,
                bits_per_sample=self.options.get("bits_per_sample", self.bits_per_channel),
                config=self.config,
            )
        elif media_format == "MP3":
            # MP3 audio methods
            self.stego = MP3Steganography(
                password=self.password,
                security_level=2,
                coefficient_bits=self.options.get("coefficient_bits", self.bits_per_channel),
                use_bit_reservoir=self.options.get("use_bit_reservoir", True),
                preserve_quality=self.options.get("preserve_quality", True),
                config=self.config,
            )
        else:
            # PNG/BMP methods (existing)
            if self.method == "adaptive":
                self.stego = AdaptiveLSBStego(
                    password=self.password, security_level=2, config=self.config
                )
            else:
                self.stego = LSBImageStego(
                    password=self.password,
                    security_level=1,
                    bits_per_channel=self.bits_per_channel,
                    config=self.config,
                )

    def hide_data_in_media(
        self, encrypted_data: bytes, cover_media_path: str, output_media_path: str
    ) -> None:
        """
        Hide encrypted data in cover media (image or audio)

        Args:
            encrypted_data: Already encrypted data to hide
            cover_media_path: Path to cover media file (image or audio)
            output_media_path: Path for output steganographic media

        Raises:
            CoverMediaError: If cover media is invalid or unsupported
            CapacityError: If data doesn't fit in media
            SteganographyError: If hiding operation fails
        """
        try:
            # Validate cover media exists
            if not os.path.exists(cover_media_path):
                raise CoverMediaError(f"Cover media not found: {cover_media_path}")

            # Read cover media
            with open(cover_media_path, "rb") as f:
                cover_data = f.read()

            # Detect media format and create appropriate steganography instance
            media_format = self._detect_media_format(cover_data)
            if media_format == "UNKNOWN":
                raise CoverMediaError(f"Unsupported media format in: {cover_media_path}")

            self._create_stego_instance(media_format)

            # Standard image/audio handling
            # Check capacity
            capacity = self.stego.calculate_capacity(cover_data)
            if len(encrypted_data) > capacity:
                raise CapacityError(len(encrypted_data), capacity, f"{media_format} media")

            # Hide data
            stego_data = self.stego.hide_data(cover_data, encrypted_data)

            # Read it back before anything is written (gitlab#388): a cover the
            # data does not survive in (samples compressed again, a sample
            # format the hiding does not take, the end marker inside the data)
            # must not end as a file that looks like a success.
            self._verify_hidden_data(stego_data, encrypted_data)

            # Write output: complete or not at all
            self._write_output(output_media_path, stego_data)

        except Exception as e:
            if isinstance(e, (SteganographyError, CoverMediaError, CapacityError)):
                raise
            raise SteganographyError(f"Failed to hide data in media: {e}")

    def _verify_hidden_data(self, stego_data: bytes, expected: bytes) -> None:
        """Extract from freshly written media and compare with what was hidden.

        Works the way ``extract_data_from_media`` does: the format is detected
        from the bytes and a new instance is built for it.

        Args:
            stego_data: The media as it would be written.
            expected: The data that was hidden.

        Raises:
            SteganographyError: The data does not come back unchanged. The
                message names neither data.
        """
        refusal = (
            "the hidden data could not be read back from the result; nothing was "
            "written. Use another cover (a lossless format such as PNG, or another file)"
        )
        hiding_instance = self.stego
        try:
            media_format = self._detect_media_format(stego_data)
            if media_format == "UNKNOWN":
                raise SteganographyError(refusal)
            self._create_stego_instance(media_format)
            try:
                recovered = self.stego.extract_data(stego_data)
            except Exception as error:
                raise SteganographyError(f"{refusal} ({type(error).__name__})") from None
            if not isinstance(recovered, (bytes, bytearray)) or bytes(recovered) != expected:
                marker = getattr(hiding_instance, "eof_marker", None)
                if marker and marker in expected:
                    # nothing is wrong with the cover: the data itself holds
                    # the byte sequence that marks its end
                    raise SteganographyError(
                        "the encrypted data happens to contain the byte sequence that "
                        "marks the end of hidden data and would be cut short on "
                        "extraction; nothing was written. Encrypt the file again (a new "
                        "salt and nonce give different data) and hide that result"
                    )
                raise SteganographyError(refusal)
        finally:
            self.stego = hiding_instance

    @staticmethod
    def _write_output(output_media_path: str, stego_data: bytes) -> None:
        """Write the media so that a failure leaves an earlier file as it was.

        A temporary file beside the target (created exclusively, owner-only
        until it is complete), flushed to disk, given the mode of the file it
        replaces - or the mode a newly created file would have had - and
        renamed over the target. A symbolic link at the target is refused
        (gitlab#423: it used to be resolved, and the media was renamed into
        the directory of whatever the link pointed to). A target that is no
        regular file (a pipe, a device) is written through the output writer
        of the package, which takes it only where the run claimed a stream.

        Args:
            output_media_path: Where the media goes.
            stego_data: Its bytes.

        Raises:
            SteganographyError: The target is a symbolic link.
            OSError: The file could not be written; the target is unchanged.
        """
        from ...modules.crypt_utils import (
            OUTPUT_FILE,
            open_distinct_output,
            output_claim,
            remember_output_claim,
        )

        target = os.fspath(output_media_path)
        try:
            existing = os.lstat(target)  # the entry itself, never its target
        except FileNotFoundError:
            existing = None
        if existing is not None and stat.S_ISLNK(existing.st_mode):
            raise SteganographyError(
                "the output is a symbolic link; the media is not written through it "
                "(name the target itself if that is intended)"
            )
        if existing is not None and not stat.S_ISREG(existing.st_mode):
            with open_distinct_output(target, owner_only=False) as handle:
                handle.write(stego_data)
            return
        if existing is not None:
            mode = stat.S_IMODE(existing.st_mode)
        else:
            current = os.umask(0)
            os.umask(current)
            mode = 0o666 & ~current
        directory = os.path.dirname(target) or "."
        fd, temporary = tempfile.mkstemp(prefix=".stego_", suffix=".part", dir=directory)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(stego_data)
                handle.flush()
                os.fsync(handle.fileno())
                if hasattr(os, "fchmod"):
                    os.fchmod(handle.fileno(), mode)
            if not hasattr(os, "fchmod"):
                os.chmod(temporary, mode)  # pragma: no cover - Windows
            os.replace(temporary, target)
            if output_claim(target) is not None:
                # the name now leads to the file this run wrote: a later
                # rewrite of the output finds that file, not the reservation
                remember_output_claim(target, OUTPUT_FILE)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise
        try:
            directory_fd = os.open(directory, os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(directory_fd)
        except OSError:
            pass
        finally:
            os.close(directory_fd)

    def extract_data_from_media(self, stego_media_path: str) -> bytes:
        """
        Extract encrypted data from steganographic media (image or audio)

        Args:
            stego_media_path: Path to steganographic media file

        Returns:
            Extracted encrypted data

        Raises:
            CoverMediaError: If media file is invalid or unsupported
            SteganographyError: If extraction fails
        """
        try:
            # Validate media exists
            if not os.path.exists(stego_media_path):
                raise CoverMediaError(f"Steganographic media not found: {stego_media_path}")

            # Read media
            with open(stego_media_path, "rb") as f:
                stego_data = f.read()

            # Detect media format and create appropriate steganography instance
            media_format = self._detect_media_format(stego_data)
            if media_format == "UNKNOWN":
                raise CoverMediaError(f"Unsupported media format in: {stego_media_path}")

            self._create_stego_instance(media_format)

            # Standard image/audio handling
            # Extract data
            encrypted_data = self.stego.extract_data(stego_data)

            return encrypted_data

        except Exception as e:
            if isinstance(e, (SteganographyError, CoverMediaError)):
                raise
            raise SteganographyError(f"Failed to extract data from media: {e}")

    # Backward compatibility methods
    def hide_data_in_image(
        self, encrypted_data: bytes, cover_image_path: str, output_image_path: str
    ) -> None:
        """Backward compatibility method for hide_data_in_media"""
        return self.hide_data_in_media(encrypted_data, cover_image_path, output_image_path)

    def extract_data_from_image(self, stego_image_path: str) -> bytes:
        """Backward compatibility method for extract_data_from_media"""
        return self.extract_data_from_media(stego_image_path)

    def get_capacity(self, cover_media_path: str) -> int:
        """
        Get hiding capacity for cover media (image or audio)

        Args:
            cover_media_path: Path to cover media file

        Returns:
            Maximum bytes that can be hidden
        """
        with open(cover_media_path, "rb") as f:
            cover_data = f.read()

        # Detect format and create instance if needed
        media_format = self._detect_media_format(cover_data)
        if media_format == "UNKNOWN":
            raise CoverMediaError(f"Unsupported media format: {cover_media_path}")

        self._create_stego_instance(media_format)

        return self.stego.calculate_capacity(cover_data)


def create_steganography_transport(args) -> Optional[SteganographyTransport]:
    """
    Create steganography transport from CLI arguments

    Args:
        args: Parsed CLI arguments

    Returns:
        SteganographyTransport instance or None if not using steganography
    """
    # Check if steganography is requested
    stego_hide = getattr(args, "stego_hide", None)
    stego_extract = getattr(args, "stego_extract", False)

    if not stego_hide and not stego_extract:
        return None

    try:
        # Extract steganography options
        method = getattr(args, "stego_method", "lsb")
        bits_per_channel = getattr(args, "stego_bits_per_channel", 1)

        # Use dedicated steganography password for security
        stego_password = getattr(args, "stego_password", None)

        options = {
            "randomize_pixels": getattr(args, "stego_randomize_pixels", False),
            "decoy_data": getattr(args, "stego_decoy_data", False),
            "preserve_stats": True,
            # JPEG-specific options
            "jpeg_quality": getattr(args, "jpeg_quality", 85),
        }

        return SteganographyTransport(
            method=method,
            bits_per_channel=bits_per_channel,
            password=stego_password,
            **options,
        )

    except ImportError as e:
        logger.error(f"Steganography dependencies not available: {e}")
        raise SteganographyError(
            "Steganography requires additional dependencies. "
            "Install with: pip install Pillow numpy"
        )


def is_steganography_available() -> bool:
    """Check if steganography dependencies are available"""
    try:
        import numpy as np
        from PIL import Image

        return True
    except ImportError:
        return False
