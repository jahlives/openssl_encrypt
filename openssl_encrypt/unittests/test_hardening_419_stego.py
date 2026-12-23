#!/usr/bin/env python3
"""gitlab#419: extraction refuses an image over the pixel limit, on every image path."""

import contextlib
import inspect
import io
import os
import unittest
from unittest import mock

try:
    from PIL import Image

    from openssl_encrypt.plugins.steganography.core import CoverMediaError, limits
    from openssl_encrypt.plugins.steganography.core.exceptions import SteganographyError
    from openssl_encrypt.plugins.steganography.formats import image as image_module
    from openssl_encrypt.plugins.steganography.formats import jpeg, tiff, webp
    from openssl_encrypt.plugins.steganography.formats.image import LSBImageStego

    AVAILABLE = True
except Exception:  # pragma: no cover - optional dependency
    AVAILABLE = False

SECRET = b"hidden bytes for the pixel limit test " * 4


def _image_bytes(image_format, size=(64, 64)):
    buffer = io.BytesIO()
    Image.frombytes("RGB", size, os.urandom(size[0] * size[1] * 3)).save(
        buffer, format=image_format, **({"lossless": True} if image_format == "WEBP" else {})
    )
    return buffer.getvalue()


class _Sized:
    def __init__(self, width, height):
        self.size = (width, height)


@unittest.skipUnless(AVAILABLE, "steganography dependencies not available")
class TestLimit(unittest.TestCase):
    def setUp(self):
        limits._warned_overrides.clear()

    def test_default_is_pillows_warning_threshold(self):
        self.assertEqual(limits.STEGO_EXTRACT_MAX_PIXELS, 89_478_485)
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(limits.STEGO_EXTRACT_MAX_PIXELS_ENV, None)
            self.assertEqual(limits.extraction_pixel_limit(), 89_478_485)

    def test_override_is_a_positive_decimal_number_or_ignored_with_a_warning(self):
        for value, expected in (("5000", 5000), (" 7000 ", 7000)):
            with mock.patch.dict(os.environ, {limits.STEGO_EXTRACT_MAX_PIXELS_ENV: value}):
                self.assertEqual(limits.extraction_pixel_limit(), expected)
        for value in ("nonsense", "-5", "0", "1e9", "٣", "²", "12.5"):
            with self.subTest(value=value):
                err = io.StringIO()
                with mock.patch.dict(os.environ, {limits.STEGO_EXTRACT_MAX_PIXELS_ENV: value}):
                    with contextlib.redirect_stderr(err):
                        limit = limits.extraction_pixel_limit()
                        limits.extraction_pixel_limit()
                if value == "٣":  # a decimal digit of another script is a number: 3
                    self.assertEqual(limit, 3)
                    continue
                self.assertEqual(limit, limits.STEGO_EXTRACT_MAX_PIXELS)
                self.assertEqual(err.getvalue().count("is ignored"), 1)

    def test_override_cannot_exceed_what_pillow_opens(self):
        hard = limits._hard_pixel_limit()
        with mock.patch.dict(os.environ, {limits.STEGO_EXTRACT_MAX_PIXELS_ENV: str(hard * 10)}):
            self.assertEqual(limits.extraction_pixel_limit(), hard)

    def test_message_offers_the_override_only_where_it_can_help(self):
        with self.assertRaises(CoverMediaError) as caught:
            limits.refuse_oversized_image(_Sized(10_000, 9_000))  # 90 MP
        self.assertIn(limits.STEGO_EXTRACT_MAX_PIXELS_ENV, str(caught.exception))
        self.assertIn("10000x9000", str(caught.exception))
        with self.assertRaises(CoverMediaError) as caught:
            limits.refuse_oversized_image(_Sized(20_000, 20_000))  # beyond Pillow
        self.assertNotIn(limits.STEGO_EXTRACT_MAX_PIXELS_ENV, str(caught.exception))
        limits.refuse_oversized_image(_Sized(9_000, 9_000))  # 81 MP: within


@unittest.skipUnless(AVAILABLE, "steganography dependencies not available")
class TestEveryImageExtractor(unittest.TestCase):
    def test_lsb_extracts_within_the_limit(self):
        stego = LSBImageStego().hide_data(_image_bytes("PNG"), SECRET)
        self.assertEqual(LSBImageStego().extract_data(stego), SECRET)

    def test_lsb_refuses_before_pixels_are_read(self):
        stego = LSBImageStego().hide_data(_image_bytes("PNG"), SECRET)
        with mock.patch.object(limits, "STEGO_EXTRACT_MAX_PIXELS", 64 * 64 - 1):
            with mock.patch.object(LSBImageStego, "_get_image_pixels") as pixels:
                with self.assertRaises(CoverMediaError):
                    LSBImageStego().extract_data(stego)
            pixels.assert_not_called()

    def test_every_extract_path_that_opens_an_image_checks_it(self):
        for module in (image_module, tiff, webp, jpeg):
            source = inspect.getsource(module)
            for match in __import__("re").finditer(
                r"def extract_data\(.*?(?=\n    def |\Z)", source, 16
            ):
                body = match.group(0)
                if "Image.open(" in body or "_load_image_from_bytes(" in body:
                    self.assertTrue(
                        "refuse_oversized_image(image)" in body
                        or "_refuse_oversized_image(image)" in body,
                        f"{module.__name__}: an extract_data opens an image without the check",
                    )

    def test_tiff_webp_and_jpeg_refuse_an_image_over_the_limit(self):
        cases = (
            (tiff, "TIFF", 2048),
            (webp, "WEBP", 0),
            (jpeg, "JPEG", 2048),
        )
        for module, image_format, _minimum in cases:
            classes = [
                cls
                for _name, cls in inspect.getmembers(module, inspect.isclass)
                if cls.__module__ == module.__name__ and "extract_data" in vars(cls)
            ]
            self.assertTrue(classes, module.__name__)
            data = _image_bytes(image_format, size=(96, 96))
            for cls in classes:
                with self.subTest(extractor=cls.__name__):
                    with mock.patch.object(limits, "STEGO_EXTRACT_MAX_PIXELS", 96 * 96 - 1):
                        with self.assertRaises(SteganographyError) as caught:
                            cls().extract_data(data)
                    self.assertIn("too large to extract from", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
