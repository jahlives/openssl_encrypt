#!/usr/bin/env python3
"""gitlab#419: extraction refuses an image over the pixel limit, with a clear message."""

import io
import os
import unittest
from unittest import mock

try:
    from PIL import Image

    from openssl_encrypt.plugins.steganography.core import CoverMediaError
    from openssl_encrypt.plugins.steganography.formats import image as image_module
    from openssl_encrypt.plugins.steganography.formats.image import LSBImageStego

    AVAILABLE = True
except Exception:  # pragma: no cover - optional dependency
    AVAILABLE = False

SECRET = b"hidden bytes for the pixel limit test " * 4


@unittest.skipUnless(AVAILABLE, "steganography dependencies not available")
class TestExtractionPixelLimit(unittest.TestCase):
    def _stego_png(self):
        buffer = io.BytesIO()
        Image.frombytes("RGB", (64, 64), os.urandom(64 * 64 * 3)).save(buffer, format="PNG")
        return LSBImageStego().hide_data(buffer.getvalue(), SECRET)

    def test_limit_is_pillows_warning_threshold(self):
        self.assertEqual(image_module.STEGO_EXTRACT_MAX_PIXELS, 89_478_485)

    def test_within_the_limit_extracts(self):
        self.assertEqual(LSBImageStego().extract_data(self._stego_png()), SECRET)

    def test_over_the_limit_is_refused_before_pixels_are_read(self):
        stego = self._stego_png()
        with mock.patch.object(image_module, "STEGO_EXTRACT_MAX_PIXELS", 64 * 64 - 1):
            with mock.patch.object(LSBImageStego, "_get_image_pixels") as pixels:
                with self.assertRaises(CoverMediaError) as caught:
                    LSBImageStego().extract_data(stego)
            pixels.assert_not_called()
        self.assertIn("64x64", str(caught.exception))
        self.assertIn("OPENSSL_ENCRYPT_STEGO_MAX_PIXELS", str(caught.exception))

    def test_the_override_raises_the_limit(self):
        stego = self._stego_png()
        with mock.patch.object(image_module, "STEGO_EXTRACT_MAX_PIXELS", 10):
            with mock.patch.dict(os.environ, {"OPENSSL_ENCRYPT_STEGO_MAX_PIXELS": "5000"}):
                self.assertEqual(LSBImageStego().extract_data(stego), SECRET)
            with mock.patch.dict(os.environ, {"OPENSSL_ENCRYPT_STEGO_MAX_PIXELS": "nonsense"}):
                with self.assertRaises(CoverMediaError):
                    LSBImageStego().extract_data(stego)


if __name__ == "__main__":
    unittest.main()
