#!/usr/bin/env python3
"""gitlab#417: QR images of an exported key are created exclusively and owner-only.

``keystore_cli export-qr`` handed the path to the image library, which opened it
like any file: mode from the umask (world-readable as a rule), through a link at
that name, over an existing file. The image of a private export holds the
decrypted private key (compressed, not encrypted).
"""

import argparse
import os
import stat
import sys
import tempfile
import unittest
from unittest import mock

import pytest

from openssl_encrypt.modules import keystore_cli

pytestmark = pytest.mark.skipif(
    not getattr(keystore_cli, "QR_AVAILABLE", False), reason="QR support not installed"
)

POSIX = os.name == "posix"


class _FakeKeystore:
    """Stands in for PQCKeystore: the handler only loads it and exports one key."""

    exported = []

    def __init__(self, path):
        self.path = path

    def load_keystore(self, password):
        return True

    def export_key(self, key_id, key_password, include_private):
        type(self).exported.append(include_private)
        data = {"algorithm": "ml-kem-512", "public_key": "cHVi"}
        if include_private:
            data["private_key"] = "cHJpdg=="
        return data


def _args(output, **given):
    values = dict(
        keystore="ks.pqc",
        key_id="k1",
        output_path=output,
        public_only=False,
        include_private=False,
        multi_qr=False,
        key_password_file=None,
        compression=True,
        quiet=False,
    )
    values.update(given)
    return argparse.Namespace(**values)


class ExportQrBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.tmp, ignore_errors=True)
        _FakeKeystore.exported = []
        patcher = mock.patch.object(keystore_cli, "PQCKeystore", _FakeKeystore)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.err = []
        patcher = mock.patch.object(
            keystore_cli, "eprint", lambda *a, **k: self.err.append(" ".join(map(str, a)))
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        self.old_umask = os.umask(0o022)
        self.addCleanup(os.umask, self.old_umask)

    def run_export(self, name="out.png", **given):
        path = os.path.join(self.tmp, name)
        code = keystore_cli.handle_export_qr_command(_args(path, **given), "pw")
        return code, path, "\n".join(self.err)


class TestPrivateExport(ExportQrBase):
    def private(self, **given):
        given.setdefault("include_private", True)
        return self.run_export(**given)

    @unittest.skipUnless(POSIX, "POSIX modes")
    def test_image_is_owner_only_under_a_permissive_umask(self):
        code, path, err = self.private()
        self.assertEqual(code, 0, err)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        with open(path, "rb") as handle:
            self.assertEqual(handle.read(8), b"\x89PNG\r\n\x1a\n")
        self.assertEqual(_FakeKeystore.exported, [True])

    @unittest.skipUnless(POSIX, "symlinks")
    def test_a_link_at_the_name_is_not_written_through(self):
        victim = os.path.join(self.tmp, "victim")
        with open(victim, "w") as handle:
            handle.write("keep me")
        os.symlink(victim, os.path.join(self.tmp, "out.png"))
        code, path, err = self.private()
        self.assertEqual(code, 1, err)
        with open(victim) as handle:
            self.assertEqual(handle.read(), "keep me")
        self.assertTrue(os.path.islink(path))

    def test_an_existing_file_is_refused_and_left_alone(self):
        path = os.path.join(self.tmp, "out.png")
        with open(path, "w") as handle:
            handle.write("earlier")
        code, _, err = self.private()
        self.assertEqual(code, 1, err)
        self.assertIn("already exists", err)
        with open(path) as handle:
            self.assertEqual(handle.read(), "earlier")

    def test_a_refused_target_is_refused_before_the_key_is_exported(self):
        path = os.path.join(self.tmp, "out.png")
        with open(path, "w") as handle:
            handle.write("earlier")
        self.private()
        self.assertEqual(_FakeKeystore.exported, [])

    @unittest.skipUnless(POSIX, "POSIX modes")
    def test_multi_part_images_are_owner_only_and_none_is_left_after_a_failure(self):
        from PIL import Image

        images = [Image.new("1", (8, 8)) for _ in range(3)]
        with mock.patch.object(
            keystore_cli.QRKeyDistribution, "create_key_qr", lambda *a, **k: images
        ):
            code, path, err = self.private(multi_qr=True)
        self.assertEqual(code, 0, err)
        base = os.path.splitext(path)[0]
        for number in (1, 2, 3):
            part = f"{base}_part_{number:02d}.png"
            self.assertEqual(stat.S_IMODE(os.stat(part).st_mode), 0o600, part)

        # second run: part 2 exists -> nothing of this run stays behind
        for number in (1, 3):
            os.unlink(f"{base}_part_{number:02d}.png")
        self.err.clear()
        with mock.patch.object(
            keystore_cli.QRKeyDistribution, "create_key_qr", lambda *a, **k: images
        ):
            code, path, err = self.private(multi_qr=True)
        self.assertEqual(code, 1, err)
        self.assertFalse(os.path.exists(f"{base}_part_01.png"))
        self.assertFalse(os.path.exists(f"{base}_part_03.png"))

    def test_a_failed_write_leaves_no_image(self):
        from PIL import Image

        class Broken(Image.Image):
            def save(self, fp, format=None, **params):
                fp.write(b"partial")
                raise OSError("disk full")

        with mock.patch.object(
            keystore_cli.QRKeyDistribution, "create_key_qr", lambda *a, **k: Broken()
        ):
            code, path, err = self.private()
        self.assertEqual(code, 1, err)
        self.assertFalse(os.path.exists(path))

    def test_the_private_key_is_announced_also_under_quiet(self):
        code, _, err = self.private(quiet=True)
        self.assertEqual(code, 0, err)
        self.assertIn("private key", err)
        self.assertIn("not encrypted", err.lower())


class TestTheChoiceIsExplicit(ExportQrBase):
    def test_both_options_contradict_each_other(self):
        code, path, err = self.run_export(public_only=True, include_private=True)
        self.assertEqual(code, 1, err)
        self.assertFalse(os.path.exists(path))
        self.assertEqual(_FakeKeystore.exported, [])

    def test_neither_option(self):
        code, path, err = self.run_export()
        if keystore_cli.QR_PRIVATE_EXPORT_NEEDS_OPTION:  # the 1.5 line
            self.assertEqual(code, 1, err)
            self.assertIn("--include-private", err)
            self.assertFalse(os.path.exists(path))
            self.assertEqual(_FakeKeystore.exported, [])
        else:  # the 1.4 line keeps the command line of 1.4.9 and says what it does
            self.assertEqual(code, 0, err)
            self.assertEqual(_FakeKeystore.exported, [True])
            self.assertIn("--include-private", err)
            self.assertIn("not encrypted", err.lower())
            if POSIX:
                self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_the_parser_knows_the_option(self):
        with mock.patch.object(sys, "argv", ["keystore_cli", "export-qr", "--help"]):
            out = []
            with mock.patch("sys.stdout.write", lambda text: out.append(text)):
                with self.assertRaises(SystemExit):
                    keystore_cli.main()
        self.assertIn("--include-private", "".join(out))


class TestPublicExport(ExportQrBase):
    @unittest.skipUnless(POSIX, "POSIX modes")
    def test_public_image_is_readable_but_never_written_through_a_link_or_over_a_file(self):
        code, path, err = self.run_export(public_only=True)
        self.assertEqual(code, 0, err)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o644)
        self.assertEqual(_FakeKeystore.exported, [False])
        self.assertNotIn("not encrypted", err.lower())

        self.err.clear()
        code, _, err = self.run_export(public_only=True)
        self.assertEqual(code, 1, err)
        self.assertIn("already exists", err)

        victim = os.path.join(self.tmp, "victim")
        with open(victim, "w") as handle:
            handle.write("keep me")
        os.symlink(victim, os.path.join(self.tmp, "linked.png"))
        self.err.clear()
        code, _, err = self.run_export(name="linked.png", public_only=True)
        self.assertEqual(code, 1, err)
        with open(victim) as handle:
            self.assertEqual(handle.read(), "keep me")


class TestReviewFollowUps(ExportQrBase):
    @unittest.skipUnless(POSIX, "POSIX modes")
    def test_a_public_image_is_not_wider_than_a_strict_umask(self):
        os.umask(0o077)
        code, path, err = self.run_export(public_only=True)
        self.assertEqual(code, 0, err)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_private_export_where_owner_only_cannot_be_enforced(self):
        """Windows without pywin32: no DACL is applied."""
        from openssl_encrypt.modules.portable_media import qr_distribution

        with mock.patch.object(qr_distribution, "owner_only_is_enforceable", lambda: False):
            code, path, err = self.run_export(include_private=True, quiet=True)
        if keystore_cli.QR_PRIVATE_EXPORT_NEEDS_OPTION:  # the 1.5 line refuses
            self.assertEqual(code, 1, err)
            self.assertIn("pywin32", err)
            self.assertFalse(os.path.exists(path))
            self.assertEqual(_FakeKeystore.exported, [])
        else:  # the 1.4 line warns, also under --quiet
            self.assertEqual(code, 0, err)
            self.assertIn("pywin32", err)
            self.assertIn("cannot be restricted", err)

    def test_a_public_export_is_not_affected_by_that(self):
        from openssl_encrypt.modules.portable_media import qr_distribution

        with mock.patch.object(qr_distribution, "owner_only_is_enforceable", lambda: False):
            code, _, err = self.run_export(public_only=True)
        self.assertEqual(code, 0, err)
        self.assertNotIn("pywin32", err)


class TestTheLibraryHelper(unittest.TestCase):
    """``portable_media.create_key_qr(..., output_path=...)`` saved through a plain open too."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.tmp, ignore_errors=True)
        self.old_umask = os.umask(0o022)
        self.addCleanup(os.umask, self.old_umask)

    def _create(self, name="k.png"):
        from openssl_encrypt.modules.portable_media import create_key_qr

        path = os.path.join(self.tmp, name)
        create_key_qr(b"key material", "k", output_path=path)
        return path

    @unittest.skipUnless(POSIX, "POSIX modes")
    def test_the_image_is_owner_only(self):
        path = self._create()
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_an_existing_file_is_not_overwritten(self):
        from openssl_encrypt.modules.portable_media.qr_distribution import QRKeyError

        path = os.path.join(self.tmp, "k.png")
        with open(path, "w") as handle:
            handle.write("earlier")
        with self.assertRaises(QRKeyError):
            self._create()
        with open(path) as handle:
            self.assertEqual(handle.read(), "earlier")

    @unittest.skipUnless(POSIX, "symbolic links")
    def test_a_link_is_not_written_through(self):
        from openssl_encrypt.modules.portable_media.qr_distribution import QRKeyError

        victim = os.path.join(self.tmp, "victim")
        with open(victim, "w") as handle:
            handle.write("keep me")
        os.symlink(victim, os.path.join(self.tmp, "k.png"))
        with self.assertRaises(QRKeyError):
            self._create()
        with open(victim) as handle:
            self.assertEqual(handle.read(), "keep me")


class TestTheImageFile(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.tmp, ignore_errors=True)

    def test_the_written_image_is_the_image(self):
        """Byte for byte a PNG: decoded again and compared pixel by pixel."""
        from PIL import Image

        from openssl_encrypt.modules.portable_media import qr_distribution

        qr = qr_distribution.QRKeyDistribution().create_key_qr(b"key material \n\r\n" * 4, "k")
        path = os.path.join(self.tmp, "k.png")
        qr_distribution.save_qr_images(qr, path, private=True)
        with Image.open(path) as loaded:
            loaded.load()
            self.assertEqual(loaded.format, "PNG")
            original = qr.get_image() if hasattr(qr, "get_image") else qr
            self.assertEqual(loaded.size, original.size)
            self.assertEqual(
                list(loaded.convert("1").getdata()), list(original.convert("1").getdata())
            )

    def test_the_file_is_opened_binary_exclusive_and_without_following(self):
        """Where the platform has O_BINARY (Windows) it must be set: a
        descriptor opened without it is in text mode."""
        from PIL import Image

        from openssl_encrypt.modules.portable_media import qr_distribution

        seen = {}
        real_open = os.open

        def spying_open(path, flags, mode=0o777, **kw):
            seen["flags"] = flags
            return real_open(path, flags & ~0x8000_0000, mode, **kw)

        with mock.patch.object(os, "O_BINARY", 0x8000_0000, create=True), mock.patch.object(
            qr_distribution.os, "open", spying_open
        ):
            qr_distribution.write_qr_image(
                Image.new("1", (8, 8)), os.path.join(self.tmp, "b.png"), private=True
            )
        self.assertTrue(seen["flags"] & 0x8000_0000)
        self.assertTrue(seen["flags"] & os.O_EXCL)
        if hasattr(os, "O_NOFOLLOW"):
            self.assertTrue(seen["flags"] & os.O_NOFOLLOW)

    def test_a_failed_create_removes_nothing(self):
        """Only a file this call created is ever taken back."""
        from PIL import Image

        from openssl_encrypt.modules.portable_media import qr_distribution

        path = os.path.join(self.tmp, "other.png")
        with open(path, "w") as handle:
            handle.write("somebody else's")

        def refusing_open(*a, **k):
            raise PermissionError(13, "Permission denied")

        with mock.patch.object(qr_distribution.os, "open", refusing_open):
            with self.assertRaises(qr_distribution.QRImageTargetError):
                qr_distribution.write_qr_image(Image.new("1", (8, 8)), path, private=True)
        with open(path) as handle:
            self.assertEqual(handle.read(), "somebody else's")

    def test_a_failed_protection_step_takes_the_new_file_back(self):
        from PIL import Image

        from openssl_encrypt.modules.portable_media import qr_distribution

        path = os.path.join(self.tmp, "w.png")

        def failing(_path):
            raise OSError("no DACL")

        with mock.patch.object(qr_distribution.sys, "platform", "win32"), mock.patch.object(
            qr_distribution, "_restrict_to_owner_on_windows", failing
        ):
            with self.assertRaises(OSError):
                qr_distribution.write_qr_image(Image.new("1", (8, 8)), path, private=True)
        self.assertFalse(os.path.exists(path))


if __name__ == "__main__":
    unittest.main()
