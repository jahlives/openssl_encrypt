#!/usr/bin/env python3
"""gitlab#388: steganography with Pillow 13, and hiding that fails loudly.

- ``Image.fromarray(..., mode=...)`` no longer accepts a mode for 16-bit data
  in Pillow 13. The TIFF code caught the error and returned the cover: hiding
  in a 16-bit TIFF "succeeded" with nothing hidden. 32-bit integer and float
  TIFFs behaved like that in every release.
- JPEG covers never gave the data back: the output was written all the same.

A hide now either yields a file the data can be read back from, or raises and
writes nothing. Reading is unchanged: the files in ``testfiles/stego_149`` were
written by v1.4.9 (Pillow 12.3.0) and must stay readable.
"""

import io
import os
import tempfile
import unittest
from unittest import mock

try:
    import numpy as np
    from PIL import Image

    from openssl_encrypt.plugins.steganography.core import (
        CoverMediaError,
        SteganographyConfig,
        SteganographyError,
    )
    from openssl_encrypt.plugins.steganography.formats.jpeg import JPEGSteganography
    from openssl_encrypt.plugins.steganography.formats.tiff import (
        TIFFSteganography,
        create_tiff_test_image,
    )
    from openssl_encrypt.plugins.steganography.transport import SteganographyTransport

    AVAILABLE = True
except ImportError:  # pragma: no cover - optional dependencies
    AVAILABLE = False

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "testfiles", "stego_149")
FIXTURE_SECRET = b"hidden by v1.4.9 \x00\x01\x02 payload"
FIXTURE_PASSWORD = "fixture-password"  # noqa: S105 - test fixture
SECRET = bytes((7 * index + 3) % 251 for index in range(96))


def _tiff(image) -> bytes:
    buffer = io.BytesIO()
    image.save(buffer, format="TIFF", compression="raw")
    return buffer.getvalue()


def _cover(mode: str) -> bytes:
    rng = np.random.default_rng(388)
    gray = Image.fromarray(rng.integers(0, 256, (64, 64), dtype=np.uint8))
    color = Image.fromarray(rng.integers(0, 256, (64, 64, 3), dtype=np.uint8))
    if mode == "L":
        image = gray
    elif mode == "RGB":
        image = color
    elif mode in ("RGBA", "CMYK"):
        image = color.convert(mode)
    elif mode in ("P", "LA"):
        image = gray.convert(mode)
    elif mode == "1":
        image = gray.resize((256, 256)).convert("1")
    elif mode == "I;16":
        image = Image.fromarray(rng.integers(0, 65536, (64, 64), dtype=np.uint16))
    elif mode == "I":
        image = Image.fromarray(rng.integers(0, 2**31 - 1, (64, 64), dtype=np.int32))
    elif mode == "F":
        image = Image.fromarray((rng.random((64, 64)) * 255).astype(np.float32))
    else:  # pragma: no cover
        raise AssertionError(mode)
    assert image.mode == mode, (image.mode, mode)
    return _tiff(image)


def _stego(password=None):
    config = SteganographyConfig()
    config.randomize_pixel_order = bool(password)
    return TIFFSteganography(password=password, config=config)


@unittest.skipUnless(AVAILABLE, "steganography dependencies not available")
class TestTiffModes(unittest.TestCase):
    def test_modes_that_worked_keep_working(self):
        for mode in ("L", "RGB", "RGBA", "P", "LA", "CMYK", "I;16"):
            for password in (None, "pw"):
                with self.subTest(mode=mode, password=password):
                    cover = _cover(mode)
                    stego = _stego(password).hide_data(cover, SECRET)
                    self.assertEqual(_stego(password).extract_data(stego), SECRET)
                    written = Image.open(io.BytesIO(stego))
                    self.assertEqual(written.mode, mode)
                    self.assertFalse(
                        np.array_equal(np.array(written), np.array(Image.open(io.BytesIO(cover))))
                    )

    def test_sixteen_bit_hiding_touches_the_low_byte_only(self):
        cover = _cover("I;16")
        stego = _stego().hide_data(cover, SECRET)
        before = np.array(Image.open(io.BytesIO(cover))).astype(np.uint16)
        after = np.array(Image.open(io.BytesIO(stego))).astype(np.uint16)
        self.assertTrue(np.array_equal(before & 0xFFFE, after & 0xFFFE))

    def test_big_endian_sixteen_bit_cover_keeps_its_byte_order(self):
        rng = np.random.default_rng(16)
        samples = rng.integers(0, 65536, (64, 64), dtype=np.uint16)
        cover = _tiff(Image.frombytes("I;16B", (64, 64), samples.astype(">u2").tobytes()))
        self.assertEqual(cover[:2], b"MM")
        for password in (None, "pw"):
            stego = _stego(password).hide_data(cover, SECRET)
            self.assertEqual(stego[:2], b"MM")
            self.assertEqual(Image.open(io.BytesIO(stego)).mode, "I;16B")
            self.assertEqual(_stego(password).extract_data(stego), SECRET)
            after = np.array(Image.open(io.BytesIO(stego))).astype(np.uint16)
            self.assertTrue(np.array_equal(samples & 0xFFFE, after & 0xFFFE))

    def test_a_rebuilt_image_of_another_mode_is_refused(self):
        image = Image.open(io.BytesIO(_cover("P")))
        other = Image.new("L", image.size)
        with mock.patch.object(Image, "frombytes", return_value=other):
            with self.assertRaises(CoverMediaError):
                _stego()._hide_in_tiff(image, "0101")

    def test_sample_formats_that_never_took_the_data_are_refused(self):
        for mode in ("I", "F", "1"):
            with self.subTest(mode=mode):
                with self.assertRaises(CoverMediaError) as caught:
                    _stego().hide_data(_cover(mode), SECRET)
                self.assertIn("not supported", str(caught.exception))

    def test_a_failure_while_hiding_is_raised_not_answered_with_the_cover(self):
        image = Image.open(io.BytesIO(_cover("RGB")))
        with mock.patch.object(Image, "frombytes", side_effect=ValueError("boom")):
            with self.assertRaises(ValueError):
                _stego()._hide_in_tiff(image, "0101")
        cover = _cover("RGB")
        with mock.patch.object(Image, "frombytes", side_effect=ValueError("boom")):
            with self.assertRaises(SteganographyError):
                _stego().hide_data(cover, SECRET)

    def test_test_image_helper(self):
        for depth, mode in ((8, "RGB"), (16, "I;16")):
            data = create_tiff_test_image(width=40, height=40, bit_depth=depth)
            self.assertEqual(Image.open(io.BytesIO(data)).mode, mode)


@unittest.skipUnless(AVAILABLE, "steganography dependencies not available")
class TestFilesWrittenBy149(unittest.TestCase):
    def test_every_fixture_is_still_read(self):
        names = sorted(os.listdir(FIXTURES))
        self.assertEqual(len(names), 8)
        for name in names:
            with self.subTest(name=name):
                with open(os.path.join(FIXTURES, name), "rb") as handle:
                    data = handle.read()
                password = FIXTURE_PASSWORD if name.endswith("_pw.tif") else None
                self.assertEqual(_stego(password).extract_data(data), FIXTURE_SECRET)


@unittest.skipUnless(AVAILABLE, "steganography dependencies not available")
class TestJpegBasicHiding(unittest.TestCase):
    def test_a_failure_while_hiding_is_raised(self):
        image = Image.new("RGB", (64, 64), (10, 20, 30))
        with mock.patch.object(Image, "fromarray", side_effect=ValueError("boom")):
            with self.assertRaises(ValueError):
                JPEGSteganography()._hide_basic(image, "0101")


@unittest.skipUnless(AVAILABLE, "steganography dependencies not available")
class TestTransportReadsBackWhatItHid(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cover = os.path.join(self.tmp.name, "cover")
        self.output = os.path.join(self.tmp.name, "output")

    def _write_cover(self, data: bytes) -> None:
        with open(self.cover, "wb") as handle:
            handle.write(data)

    def test_tiff_and_png_round_trip(self):
        rng = np.random.default_rng(1)
        png = io.BytesIO()
        Image.fromarray(rng.integers(0, 256, (64, 64, 3), dtype=np.uint8)).save(png, format="PNG")
        for label, cover in (
            ("tiff", _cover("RGB")),
            ("tiff16", _cover("I;16")),
            ("png", png.getvalue()),
        ):
            with self.subTest(label=label):
                self._write_cover(cover)
                SteganographyTransport().hide_data_in_media(SECRET, self.cover, self.output)
                self.assertEqual(
                    SteganographyTransport().extract_data_from_media(self.output), SECRET
                )

    def test_a_cover_that_does_not_give_the_data_back_writes_nothing(self):
        """JPEG: the samples are changed and then compressed again."""
        rng = np.random.default_rng(2)
        jpeg = io.BytesIO()
        Image.fromarray(rng.integers(0, 256, (256, 256, 3), dtype=np.uint8)).save(
            jpeg, format="JPEG", quality=90
        )
        self._write_cover(jpeg.getvalue())
        with self.assertRaises(SteganographyError) as caught:
            SteganographyTransport().hide_data_in_media(SECRET, self.cover, self.output)
        self.assertIn("read back", str(caught.exception))
        self.assertFalse(os.path.exists(self.output))

    def test_an_existing_output_is_left_alone_when_the_check_fails(self):
        self._write_cover(_cover("RGB"))
        with open(self.output, "wb") as handle:
            handle.write(b"earlier")
        with mock.patch.object(TIFFSteganography, "extract_data", return_value=SECRET[:-1] + b"X"):
            with self.assertRaises(SteganographyError):
                SteganographyTransport().hide_data_in_media(SECRET, self.cover, self.output)
        with open(self.output, "rb") as handle:
            self.assertEqual(handle.read(), b"earlier")

    def test_an_error_while_reading_back_is_a_refusal_too(self):
        self._write_cover(_cover("RGB"))
        with mock.patch.object(
            TIFFSteganography, "extract_data", side_effect=RuntimeError("cannot read")
        ):
            with self.assertRaises(SteganographyError) as caught:
                SteganographyTransport().hide_data_in_media(SECRET, self.cover, self.output)
        self.assertIn("read back", str(caught.exception))
        self.assertNotIn(SECRET.hex(), str(caught.exception))
        self.assertFalse(os.path.exists(self.output))

    def test_payload_holding_the_end_marker_is_refused(self):
        """The marker inside the data would cut it short on extraction."""
        self._write_cover(_cover("RGB"))
        payload = b"abc\xff\xff\xff\xfedef" + SECRET
        with self.assertRaises(SteganographyError) as caught:
            SteganographyTransport().hide_data_in_media(payload, self.cover, self.output)
        self.assertFalse(os.path.exists(self.output))
        message = str(caught.exception)
        self.assertIn("encrypt", message.lower())
        self.assertIn("again", message)
        self.assertNotIn("another cover", message)

    def test_a_failed_write_keeps_the_earlier_output(self):
        self._write_cover(_cover("RGB"))
        with open(self.output, "wb") as handle:
            handle.write(b"earlier")
        with mock.patch("os.replace", side_effect=OSError("no space")):
            with self.assertRaises(SteganographyError):
                SteganographyTransport().hide_data_in_media(SECRET, self.cover, self.output)
        with open(self.output, "rb") as handle:
            self.assertEqual(handle.read(), b"earlier")
        self.assertEqual(sorted(os.listdir(self.tmp.name)), ["cover", "output"])

    @unittest.skipUnless(os.name == "posix", "POSIX file modes")
    def test_output_mode_and_links(self):
        self._write_cover(_cover("RGB"))
        previous = os.umask(0o027)
        try:
            SteganographyTransport().hide_data_in_media(SECRET, self.cover, self.output)
        finally:
            os.umask(previous)
        self.assertEqual(os.stat(self.output).st_mode & 0o777, 0o640)
        # an existing output keeps its mode
        os.chmod(self.output, 0o600)
        SteganographyTransport().hide_data_in_media(SECRET, self.cover, self.output)
        self.assertEqual(os.stat(self.output).st_mode & 0o777, 0o600)
        # gitlab#423 closing review: a link is refused. It used to be resolved
        # and the media renamed into the directory of whatever it pointed to.
        link = os.path.join(self.tmp.name, "link")
        os.symlink(self.output, link)
        os.unlink(self.output)
        with self.assertRaises(SteganographyError) as caught:
            SteganographyTransport().hide_data_in_media(SECRET, self.cover, link)
        self.assertIn("symbolic link", str(caught.exception))
        self.assertTrue(os.path.islink(link))
        self.assertEqual(sorted(os.listdir(self.tmp.name)), ["cover", "link"])


@unittest.skipUnless(AVAILABLE, "steganography dependencies not available")
class TestHelpText(unittest.TestCase):
    def test_hide_option_says_which_covers_are_refused(self):
        import subprocess  # nosec B404
        import sys

        result = subprocess.run(  # nosec B603
            [sys.executable, "-m", "openssl_encrypt.crypt", "encrypt", "--help"],
            capture_output=True,
            text=True,
            timeout=120,
        )
        text = " ".join(result.stdout.split())
        self.assertIn("--stego-hide", text)
        self.assertIn("JPEG and WAV covers do not pass this check", text)


if __name__ == "__main__":
    unittest.main()
