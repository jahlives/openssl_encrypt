#!/usr/bin/env python3
"""Residuals of gitlab#389 (gitlab#390).

1. Every file ``create-usb`` writes onto the drive is written to a new file
   and renamed into place, so a symbolic link planted at that name is
   replaced, not followed; a directory of the installation that is a
   symbolic link (or not a directory) is refused before anything is written
   into it.
2. ``keystore create-usb`` help says what the rounds options do.
3. Negative scrypt / balloon / hkdf ``rounds`` are refused on the
   independent-XOR path like any other value that is not 0 or 1.
4. Drive files keep sensible modes: scripts executable, documents readable.
5. The sequential chain's hkdf stage runs more than one round (FORMAT.md
   5.5); the second round used to die on a bytearray salt.
"""

import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from openssl_encrypt.modules import crypt_core
from openssl_encrypt.modules.crypt_core import EncryptionAlgorithm, decrypt_file, encrypt_file
from openssl_encrypt.modules.portable_media import usb_creator

USB_PASSWORD = "Usb-390-Master-Password!"
PASSWORD = b"Residuals-390-Strong-Password!"
PLAINTEXT = b"gitlab#390\n"
VICTIM_CONTENT = b"important original content"
TINY_ARGON2 = {
    "enabled": True,
    "time_cost": 1,
    "memory_cost": 8192,
    "parallelism": 1,
    "hash_len": 32,
    "type": 2,
    "rounds": 1,
}
POSIX = os.name == "posix"


class _Drive(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.usb = self.tmp / "usb"
        self.usb.mkdir()
        self.outside = self.tmp / "outside"
        self.outside.mkdir()
        self.victim = self.outside / "VICTIM"
        self.victim.write_bytes(VICTIM_CONTENT)
        self.keystore = self.tmp / "keystore.pqc"
        self.keystore.write_bytes(b"keystore bytes")
        self.executable = self.tmp / "tool-binary"
        self.executable.write_bytes(b"#!/bin/sh\necho tool\n")
        self.creator = usb_creator.USBDriveCreator()
        self.portable = self.usb / self.creator.PORTABLE_DIR

    def _create(self, **kw):
        kw.setdefault("force", True)
        with mock.patch.object(self.creator, "_copy_openssl_encrypt_project", return_value={}):
            return self.creator.create_portable_usb(str(self.usb), USB_PASSWORD, **kw)

    def _outside_untouched(self):
        self.assertEqual(self.victim.read_bytes(), VICTIM_CONTENT)
        self.assertEqual([p.name for p in self.outside.iterdir()], ["VICTIM"])


class TestDriveFilesNeverFollowASymlink(_Drive):
    """Each file name the creation writes, planted as a link to a file outside."""

    def _names(self):
        exe = "openssl_encrypt.exe" if os.name == "nt" else "openssl_encrypt"
        return [
            self.portable / "config" / "portable.conf",
            self.portable / "config" / "keystore.encrypted",
            self.portable / "config" / "hash_config.json",
            self.portable / "config" / self.creator.SALT_FILE,
            self.portable / "data" / ".workspace",
            self.portable / "data" / "README.txt",
            self.portable / "data" / self.creator.VAULT_FILENAME,
            self.portable / self.creator.INTEGRITY_FILE,
            self.portable / "crypt.py",
            self.portable / exe,
            self.portable / "hash_manifest.enc",
            self.portable / "VERIFY_INTEGRITY.md",
            self.usb / "autorun.inf",
            self.usb / "autorun.sh",
            self.usb / ".autorun",
        ]

    def _options(self):
        return {
            "keystore_path": str(self.keystore),
            "executable_path": str(self.executable),
            "hash_config": {"sha256": 2},  # hash rounds only (gitlab#399)
        }

    def test_fixture_names_are_what_creation_writes(self):
        result = self._create(**self._options())
        self.assertTrue(result["success"])
        for path in self._names():
            self.assertTrue(path.is_file(), f"{path} was not written - fixture out of date")

    @unittest.skipUnless(POSIX, "symbolic links")
    def test_links_to_an_existing_file(self):
        for sub in ("config", "data"):
            (self.portable / sub).mkdir(parents=True, exist_ok=True)
        for path in self._names():
            os.symlink(self.victim, path)
        result = self._create(**self._options())
        self.assertTrue(result["success"])
        self._outside_untouched()
        for path in self._names():
            self.assertFalse(path.is_symlink(), f"{path} is still a link")
            self.assertTrue(path.is_file(), path)

    @unittest.skipUnless(POSIX, "symbolic links")
    def test_dangling_links_do_not_create_their_target(self):
        for sub in ("config", "data"):
            (self.portable / sub).mkdir(parents=True, exist_ok=True)
        for index, path in enumerate(self._names()):
            os.symlink(self.outside / f"new-{index}", path)
        result = self._create(**self._options())
        self.assertTrue(result["success"])
        self._outside_untouched()

    @unittest.skipUnless(POSIX, "symbolic links")
    def test_dangling_root_autorun_link_without_force(self):
        """`exists()` is False for a dangling link, so the clash check never saw it."""
        os.symlink(self.outside / "created", self.usb / "autorun.sh")
        with self.assertRaises(usb_creator.USBCreationError) as ctx:
            self._create(force=False)
        self.assertIn("autorun.sh", str(ctx.exception))
        self.assertTrue((self.usb / "autorun.sh").is_symlink(), "refused, so left alone")
        self.assertFalse(self.portable.exists(), "nothing written before the refusal")
        self._outside_untouched()

    def test_no_temporary_files_are_left(self):
        self._create(**self._options())
        leftovers = [str(p) for p in self.usb.rglob("*.tmp")]
        self.assertEqual(leftovers, [])


@unittest.skipUnless(POSIX, "symbolic links")
class TestLinkedInstallationDirectoriesAreRefused(_Drive):
    def _assert_refused(self, **kw):
        with self.assertRaises(usb_creator.USBCreationError) as ctx:
            self._create(**kw)
        self.assertIn("symbolic link", str(ctx.exception))
        self._outside_untouched()

    def test_portable_root(self):
        os.symlink(self.outside, self.portable)
        self._assert_refused()

    def test_dangling_portable_root(self):
        os.symlink(self.outside / "new-dir", self.portable)
        self._assert_refused()
        self.assertFalse((self.outside / "new-dir").exists())

    def test_config_directory(self):
        self.portable.mkdir()
        os.symlink(self.outside, self.portable / "config")
        self._assert_refused()

    def test_data_directory(self):
        self.portable.mkdir()
        os.symlink(self.outside, self.portable / "data")
        self._assert_refused()

    def test_logs_directory(self):
        self.portable.mkdir()
        os.symlink(self.outside, self.portable / "logs")
        self._assert_refused(include_logs=True)

    def test_refusal_comes_before_any_write(self):
        self.portable.mkdir()
        os.symlink(self.outside, self.portable / "data")
        self._assert_refused()
        self.assertEqual(sorted(p.name for p in self.portable.iterdir()), ["data"])
        self.assertEqual([p.name for p in self.usb.iterdir()], [self.creator.PORTABLE_DIR])

    def test_a_file_where_a_directory_belongs(self):
        self.portable.mkdir()
        (self.portable / "config").write_text("not a directory")
        with self.assertRaises(usb_creator.USBCreationError) as ctx:
            self._create()
        self.assertIn("not a directory", str(ctx.exception))

    def test_library_directory_is_checked_up_front(self):
        self.portable.mkdir()
        os.symlink(self.outside, self.portable / "openssl_encrypt_lib")
        self._assert_refused()
        self.assertEqual(sorted(p.name for p in self.portable.iterdir()), ["openssl_encrypt_lib"])

    def test_library_directory(self):
        self.portable.mkdir()
        os.symlink(self.outside, self.portable / "openssl_encrypt_lib")
        with self.assertRaises(usb_creator.USBCreationError) as ctx:
            self.creator._copy_openssl_encrypt_project(self.portable)
        self.assertIn("symbolic link", str(ctx.exception))
        self._outside_untouched()

    def test_usb_path_itself_may_be_a_link(self):
        """The mount point the user names is theirs to choose."""
        link = self.tmp / "usb-link"
        os.symlink(self.usb, link)
        with mock.patch.object(self.creator, "_copy_openssl_encrypt_project", return_value={}):
            result = self.creator.create_portable_usb(str(link), USB_PASSWORD, force=True)
        self.assertTrue(result["success"])


@unittest.skipUnless(POSIX, "POSIX modes")
class TestDriveFileModes(_Drive):
    def _mode(self, path):
        return stat.S_IMODE(os.lstat(path).st_mode)

    def test_modes(self):
        old = os.umask(0o022)
        self.addCleanup(os.umask, old)
        self._create(
            keystore_path=str(self.keystore),
            executable_path=str(self.executable),
            hash_config={"sha256": 2},  # hash rounds only (gitlab#399)
        )
        for script in (
            self.portable / "crypt.py",
            self.usb / "autorun.sh",
            self.portable / "openssl_encrypt",
        ):
            self.assertEqual(self._mode(script), 0o755, script)
        for document in (
            self.portable / "VERIFY_INTEGRITY.md",
            self.usb / "autorun.inf",
            self.usb / ".autorun",
        ):
            self.assertEqual(self._mode(document), 0o644, document)
        for private in (
            self.portable / "config" / "portable.conf",
            self.portable / "config" / "keystore.encrypted",
            self.portable / "config" / self.creator.SALT_FILE,
            self.portable / self.creator.INTEGRITY_FILE,
            self.portable / "data" / ".workspace",
            self.portable / "hash_manifest.enc",
        ):
            self.assertEqual(self._mode(private), 0o600, private)

    def test_a_strict_umask_is_never_widened(self):
        target = self.usb / "file"
        old = os.umask(0o077)
        try:
            usb_creator.USBDriveCreator._write_drive_file(target, b"x", mode=0o644)
            self.assertEqual(self._mode(target), 0o600)
            usb_creator.USBDriveCreator._write_drive_file(target, b"s", mode=0o755)
            self.assertEqual(self._mode(target), 0o700)
        finally:
            os.umask(old)
        usb_creator.USBDriveCreator._write_drive_file(target, b"y")
        self.assertEqual(self._mode(target), 0o600)
        self.assertEqual(target.read_bytes(), b"y")


class TestNegativeRoundsAreRefused(unittest.TestCase):
    def _config(self, name, rounds):
        stage = {
            "scrypt": {"enabled": True, "n": 64, "r": 1, "p": 1},
            "balloon": {"enabled": True, "time_cost": 1, "space_cost": 16, "parallelism": 1},
            "hkdf": {"enabled": True, "info": "x"},
        }[name]
        stage["rounds"] = rounds
        return {"sha256": 2, "argon2": dict(TINY_ARGON2), name: stage}

    def test_gate(self):
        for name in ("scrypt", "balloon", "hkdf"):
            for rounds in (-1, -10):
                with self.subTest(stage=name, rounds=rounds):
                    with self.assertRaises(ValueError) as ctx:
                        crypt_core._reject_unapplied_kdf_rounds(
                            self._config(name, rounds), 14, None
                        )
                    self.assertIn(f"--{name}-rounds", str(ctx.exception))

    def test_zero_one_and_absent_stay_accepted(self):
        for name in ("scrypt", "balloon", "hkdf"):
            for rounds in (0, 1, None):
                crypt_core._reject_unapplied_kdf_rounds(self._config(name, rounds), 14, None)

    def test_the_gate_is_for_the_independent_path_only(self):
        crypt_core._reject_unapplied_kdf_rounds(self._config("scrypt", 5), 13, "sequential")

    def test_encrypt_refuses(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        src = os.path.join(tmp, "p")
        with open(src, "wb") as fh:
            fh.write(PLAINTEXT)
        out = os.path.join(tmp, "o.enc")
        with self.assertRaises(Exception) as ctx:
            encrypt_file(
                src,
                out,
                PASSWORD,
                hash_config=self._config("scrypt", -1),
                algorithm=EncryptionAlgorithm.AES_GCM,
                quiet=True,
            )
        self.assertIn("--scrypt-rounds", str(ctx.exception))
        self.assertFalse(os.path.exists(out))

    def test_rekey_normaliser_follows_the_gate(self):
        for rounds, expected in ((-1, 1), (0, 0), (1, 1), (5, 1)):
            derivation = {"kdf_config": {"scrypt": {"enabled": True, "rounds": rounds}}}
            crypt_core._normalise_unapplied_kdf_members(derivation, 14, "independent")
            self.assertEqual(derivation["kdf_config"]["scrypt"]["rounds"], expected)

    def test_reconstructed_command_shows_one_pass(self):
        meta = {
            "format_version": 14,
            "xor_mode": "independent",
            "derivation_config": {
                "kdf_config": {"scrypt": {"enabled": True, "n": 64, "r": 1, "p": 1, "rounds": -3}}
            },
        }
        out = crypt_core._reconstruct_cli_from_metadata(meta)
        self.assertIn("--scrypt-rounds 1", out)
        self.assertNotIn("--scrypt-rounds -3", out)


class TestSequentialHkdfRounds(unittest.TestCase):
    """FORMAT.md 5.5: for i in rounds: p = HKDF(ikm = p, salt = s_i, ...)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.src = os.path.join(self.tmp, "plain")
        with open(self.src, "wb") as fh:
            fh.write(PLAINTEXT)

    def _encrypt(self, rounds, name, algorithm="sha256"):
        path = os.path.join(self.tmp, name)
        encrypt_file(
            self.src,
            path,
            PASSWORD,
            hash_config={
                "sha256": 2,
                "argon2": dict(TINY_ARGON2),
                "hkdf": {
                    "enabled": True,
                    "rounds": rounds,
                    "algorithm": algorithm,
                    "info": "openssl_encrypt_hkdf",
                },
            },
            algorithm=EncryptionAlgorithm.AES_GCM,
            format_version=13,
            xor_mode="sequential",
            quiet=True,
        )
        return path

    def _decrypt(self, path):
        out = path + ".dec"
        decrypt_file(path, out, PASSWORD, quiet=True)
        with open(out, "rb") as fh:
            return fh.read()

    def test_round_trip_with_several_rounds(self):
        for rounds in (2, 3):
            with self.subTest(rounds=rounds):
                path = self._encrypt(rounds, f"r{rounds}.enc")
                meta = crypt_core.extract_file_metadata(path)["metadata"]
                self.assertEqual(meta["derivation_config"]["kdf_config"]["hkdf"]["rounds"], rounds)
                self.assertEqual(self._decrypt(path), PLAINTEXT)

    def test_second_round_matches_the_specification(self):
        """s_0 = salt, s_1 = p[0:16]; checked against HKDF computed here."""
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF

        seen = []

        class Recorder:
            def __init__(self, **kw):
                self.kw = kw
                self.inner = HKDF(**kw)

            def derive(self, ikm):
                out = self.inner.derive(bytes(ikm))
                seen.append((bytes(ikm), self.kw.get("salt"), self.kw.get("info"), out))
                return out

        with mock.patch("cryptography.hazmat.primitives.kdf.hkdf.HKDF", Recorder):
            self._encrypt(2, "spec.enc", algorithm="sha512")
        stage = [entry for entry in seen if entry[2] == b"openssl_encrypt_hkdf"]
        self.assertEqual(len(stage), 2, "expected two hkdf-stage rounds")
        (ikm0, salt0, info, out0), (ikm1, salt1, _, out1) = stage
        self.assertEqual(ikm1, out0, "round 2 takes round 1's output")
        self.assertEqual(salt1, out0[:16], "s_1 = p[0:16]")
        self.assertNotEqual(salt0, salt1)
        expected = HKDF(algorithm=hashes.SHA512(), length=len(out1), salt=salt1, info=info).derive(
            ikm1
        )
        self.assertEqual(out1, expected)

    def test_one_round_is_unchanged(self):
        path = self._encrypt(1, "r1.enc")
        self.assertEqual(self._decrypt(path), PLAINTEXT)


class TestKeystoreCreateUsbHelp(unittest.TestCase):
    def test_rounds_help_names_the_refusal(self):
        import argparse

        from openssl_encrypt.modules import keystore_cli

        parser = argparse.ArgumentParser()
        adders = [
            getattr(keystore_cli, name)
            for name in dir(keystore_cli)
            if name.startswith("_add") and "hash" in name.lower()
        ]
        self.assertTrue(adders, "hash-option builder not found")
        for add in adders:
            try:
                add(parser)
            except (TypeError, argparse.ArgumentError):
                continue
        text = parser.format_help()
        for flag in ("--scrypt-rounds", "--balloon-rounds", "--hkdf-rounds"):
            self.assertIn(flag, text)
        self.assertNotIn("Scrypt iterations", text)
        self.assertNotIn("HKDF iterations", text)
        self.assertNotIn("Balloon hashing iterations", text)
        self.assertIn("above 1", text)


if __name__ == "__main__":
    unittest.main()
