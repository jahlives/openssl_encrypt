#!/usr/bin/env python3
"""Limits for media an extraction reads (gitlab#419)."""

import os
import sys

from .exceptions import CoverMediaError

#: Most pixels an image may have for extraction: the count from which Pillow
#: warns of a decompression bomb (about 89 megapixels).
STEGO_EXTRACT_MAX_PIXELS = 89_478_485

#: Name of the environment variable that raises the limit for media that
#: really are larger.
STEGO_EXTRACT_MAX_PIXELS_ENV = "OPENSSL_ENCRYPT_STEGO_MAX_PIXELS"

_warned_overrides = set()


def _hard_pixel_limit() -> int:
    """The pixel count above which Pillow refuses to open an image at all."""
    try:
        from PIL import Image

        if Image.MAX_IMAGE_PIXELS:
            return 2 * int(Image.MAX_IMAGE_PIXELS)
    except Exception:  # nosec B110 - no Pillow, no further bound
        pass
    return 2 * STEGO_EXTRACT_MAX_PIXELS


def extraction_pixel_limit() -> int:
    """The pixel limit in effect: the default, or the override where it is valid.

    An override that is no positive decimal number is ignored, with one
    warning per value; an override above what Pillow itself opens is cut to
    that.

    Returns:
        int: The largest pixel count an image may have for extraction.
    """
    override = os.environ.get(STEGO_EXTRACT_MAX_PIXELS_ENV)
    if override is None or override == "":
        return STEGO_EXTRACT_MAX_PIXELS
    value = None
    try:
        text = override.strip()
        if text.isdecimal():
            value = int(text)
    except (ValueError, AttributeError):
        value = None
    if not value or value <= 0:
        if override not in _warned_overrides:
            _warned_overrides.add(override)
            print(
                f"WARNING: {STEGO_EXTRACT_MAX_PIXELS_ENV} is not a positive number and is "
                f"ignored; the limit stays at {STEGO_EXTRACT_MAX_PIXELS} pixels.",
                file=sys.stderr,
            )
        return STEGO_EXTRACT_MAX_PIXELS
    return min(value, _hard_pixel_limit())


def refuse_oversized_image(image) -> None:
    """Refuse to extract from an image whose pixel count is over the limit.

    Extraction builds Python objects per pixel and per extracted bit, so the
    memory it needs grows with the pixel count by a large factor: a crafted
    or simply huge image could exhaust the machine. Called right after an
    image is opened on every extraction path, before its pixels are read.

    Args:
        image: The opened image (anything with a ``size`` of two numbers).

    Raises:
        CoverMediaError: If the image has more pixels than the limit.
    """
    limit = extraction_pixel_limit()
    width, height = image.size
    if width * height <= limit:
        return
    hard = _hard_pixel_limit()
    hint = (
        f" If this image really is the carrier, {STEGO_EXTRACT_MAX_PIXELS_ENV} raises "
        f"the limit (up to {hard} pixels)."
        if limit < hard and width * height <= hard
        else ""
    )
    raise CoverMediaError(
        f"Image too large to extract from: {width}x{height} pixels ({width * height}, "
        f"limit {limit}). Extraction needs memory in proportion to the pixel count.{hint}"
    )
