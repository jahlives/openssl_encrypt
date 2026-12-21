#!/usr/bin/env python3
"""Residuals of gitlab#397 (gitlab#398).

1. Re-creation keeps the old salt on the drive (``config/salt.bin.previous``)
   while salt and vault are replaced, so a run that is cut off between the two
   does not leave the old vault without its salt; the salt that opened the old
   vault is the salt that is put back when the new vault cannot be written.
2. ``crypt.py seal`` does not remove a file that was written to while it was
   read, also when its size did not change.
7. The scrypt refusal of ``derive-password`` names the way to the 1.4.9 value
   on the 1.4 line.
8. The command line refuses a rekey that would drop recovery slots before the
   output path is reserved and before any password is asked for.
"""

import contextlib
import io
import json
import os
import shutil
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from openssl_encrypt.modules import crypt_cli, crypt_core
from openssl_encrypt.modules.crypt_core import EncryptionAlgorithm, encrypt_file
from openssl_encrypt.modules.portable_media import usb_creator
from openssl_encrypt.modules.portable_media.usb_creator import USBCreationError
from openssl_encrypt.modules.recovery_slots import generate_recovery_code

USB_PASSWORD = "Usb-398-Master-Password!"
PASSWORD = b"Residuals-398-Strong-Password!"
NEW_PASSWORD = b"Residuals-398-Other-Password!"
SALT_HEX = "00112233445566778899aabbccddeeff"
TINY_ARGON2 = {
    "enabled": True,
    "time_cost": 1,
    "memory_cost": 8192,
    "parallelism": 1,
    "hash_len": 32,
    "type": 2,
    "rounds": 1,
}
# hash rounds only: what the drive's key derivation really runs
DRIVE_CONFIG = {"sha256": 3}
FILES = {"notes.txt": b"sealed notes", "keys/id.pem": b"sealed key"}


def _run_cli(argv, env=None):
    out, err = io.StringIO(), io.StringIO()
    old_argv = sys.argv
    sys.argv = ["crypt.py", *argv]
    patched = dict(os.environ)
    patched.pop("PYTEST_CURRENT_TEST", None)
    patched.update(env or {})
    try:
        from openssl_encrypt.modules.json_output import reset_emitted

        reset_emitted()
        with mock.patch.dict(os.environ, patched, clear=True):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    crypt_cli.main()
                    code = 0
                except SystemExit as exc:
                    code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    finally:
        sys.argv = old_argv
    return code, out.getvalue(), err.getvalue()


class _Drive(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.usb = self.tmp / "usb"
        self.usb.mkdir()
        self.creator = usb_creator.USBDriveCreator()
        self.portable = self.usb / self.creator.PORTABLE_DIR
        self.config = self.portable / self.creator.CONFIG_DIR
        self.data = self.portable / self.creator.DATA_DIR
        self.salt = self.config / self.creator.SALT_FILE
        self.previous = self.config / self.creator.PREVIOUS_SALT_FILE
        self.vault = self.data / self.creator.VAULT_FILENAME

    def _create(self, password=USB_PASSWORD, **kw):
        kw.setdefault("force", True)
        kw.setdefault("hash_config", dict(DRIVE_CONFIG))
        with mock.patch.object(self.creator, "_copy_openssl_encrypt_project", return_value={}):
            return self.creator.create_portable_usb(str(self.usb), password, **kw)

    def _key(self, salt=None):
        return self.creator._derive_encryption_key(
            usb_creator.SecureBytes(USB_PASSWORD.encode()),
            dict(DRIVE_CONFIG),
            self.salt.read_bytes() if salt is None else salt,
        )

    def _seal(self, files):
        unlocked = self.data / "unlocked"
        for name, content in files.items():
            target = unlocked / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
        return self.creator._seal_and_clear(unlocked, self.vault, self._key())

    def _vault_files(self):
        dest = self.tmp / f"out-{len(list(self.tmp.iterdir()))}"
        self.creator._unlock_workspace_vault(self.vault, dest, self._key())
        return {
            p.relative_to(dest).as_posix(): p.read_bytes() for p in dest.rglob("*") if p.is_file()
        }

    def _verify(self):
        return self.creator.verify_usb_integrity(str(self.usb), USB_PASSWORD, dict(DRIVE_CONFIG))


class TestPreviousSaltIsKeptWhileThePairIsReplaced(_Drive):
    def test_nothing_is_left_after_a_normal_re_creation(self):
        self._create()
        self._seal(FILES)
        self._create()
        self.assertFalse(self.previous.exists())
        self.assertEqual(self._vault_files(), FILES)
        self.assertTrue(self._verify()["integrity_ok"])

    def test_the_old_salt_is_on_the_drive_when_the_new_one_is_written(self):
        """The order on the drive: the kept copy first, then the new salt,
        then the vault."""
        self._create()
        self._seal(FILES)
        old_salt = self.salt.read_bytes()
        written = []
        real = usb_creator.USBDriveCreator._write_drive_file

        def spy(path, data, *a, **kw):
            written.append((Path(path).name, bytes(data)))
            return real(path, data, *a, **kw)

        with mock.patch.object(usb_creator.USBDriveCreator, "_write_drive_file", side_effect=spy):
            self._create()
        names = [name for name, _ in written]
        kept = names.index(self.creator.PREVIOUS_SALT_FILE)
        self.assertLess(kept, names.index(self.creator.SALT_FILE))
        self.assertLess(names.index(self.creator.SALT_FILE), names.index("workspace.vault"))
        self.assertEqual(written[kept][1], old_salt)

    def test_a_run_cut_off_between_salt_and_vault_is_recovered_by_the_next_one(self):
        """Power is lost after the new salt was renamed into place: the old
        vault sits next to a salt it was not sealed under."""
        self._create()
        self._seal(FILES)
        old_salt, sealed = self.salt.read_bytes(), self.vault.read_bytes()
        # the state such a run leaves behind
        self.previous.write_bytes(old_salt)
        self.salt.write_bytes(os.urandom(32))
        self.assertEqual(self.vault.read_bytes(), sealed)

        self.assertTrue(self._create()["success"])
        self.assertFalse(self.previous.exists())
        self.assertEqual(self._vault_files(), FILES)
        self.assertTrue(self._verify()["integrity_ok"])

    def test_without_the_kept_copy_that_state_would_be_refused(self):
        """What the kept copy is for."""
        self._create()
        self._seal(FILES)
        self.salt.write_bytes(os.urandom(32))
        with self.assertRaises(USBCreationError):
            self._create()

    def test_the_salt_that_opened_the_vault_is_the_one_put_back(self):
        """Recovered through the kept copy, then the new vault cannot be
        written: the old vault must end up next to the salt it opens with."""
        self._create()
        self._seal(FILES)
        old_salt = self.salt.read_bytes()
        self.previous.write_bytes(old_salt)
        self.salt.write_bytes(os.urandom(32))
        with mock.patch.object(
            self.creator, "_commit_workspace_vault", side_effect=OSError(28, "No space left")
        ):
            with self.assertRaises(USBCreationError):
                self._create()
        self.assertEqual(self.salt.read_bytes(), old_salt)
        self.assertFalse(self.previous.exists())
        self.assertEqual(self._vault_files(), FILES)

    def test_a_failed_vault_write_removes_the_kept_copy_again(self):
        self._create()
        self._seal(FILES)
        salt = self.salt.read_bytes()
        with mock.patch.object(
            self.creator, "_commit_workspace_vault", side_effect=OSError(28, "No space left")
        ):
            with self.assertRaises(USBCreationError):
                self._create()
        self.assertEqual(self.salt.read_bytes(), salt)
        self.assertFalse(self.previous.exists())
        self.assertEqual(self._vault_files(), FILES)

    def test_once_the_vault_is_replaced_the_kept_copy_does_not_matter(self):
        self._create()
        self._seal(FILES)
        salt = self.salt.read_bytes()
        real = self.creator._commit_workspace_vault

        def commit_then_interrupt(vault_path, blob):
            real(vault_path, blob)
            raise KeyboardInterrupt()

        with mock.patch.object(
            self.creator, "_commit_workspace_vault", side_effect=commit_then_interrupt
        ):
            with self.assertRaises(KeyboardInterrupt):
                self._create()
        self.assertNotEqual(self.salt.read_bytes(), salt)
        self.assertEqual(self._vault_files(), FILES)
        # a later run cleans the kept copy up and carries the files on
        self._create()
        self.assertFalse(self.previous.exists())
        self.assertEqual(self._vault_files(), FILES)

    def test_a_planted_kept_copy_is_only_a_candidate(self):
        """It opens nothing unless the vault really was sealed under it."""
        self._create()
        self._seal(FILES)
        self.previous.write_bytes(b"P" * 32)
        self._create()
        self.assertFalse(self.previous.exists())
        self.assertNotEqual(self.salt.read_bytes(), b"P" * 32)
        self.assertEqual(self._vault_files(), FILES)

    @unittest.skipUnless(os.name == "posix", "needs symlinks and FIFOs")
    def test_a_kept_copy_that_is_no_regular_file_is_not_read(self):
        self._create()
        self._seal(FILES)
        os.mkfifo(self.previous)
        self.assertTrue(self._create()["success"])
        self.assertEqual(self._vault_files(), FILES)
        self.assertFalse(os.path.lexists(self.previous))

    def test_a_drive_without_a_salt_file_is_recovered_too(self):
        """Sealed under the legacy fixed salt: that is what is kept, and what
        the next run finds when this one is cut off."""
        self._create()
        self.salt.unlink()
        legacy = self.creator._LEGACY_FIXED_SALT
        unlocked = self.data / "unlocked"
        unlocked.mkdir(parents=True)
        (unlocked / "old.txt").write_bytes(b"from the old drive")
        self.creator._seal_and_clear(unlocked, self.vault, self._key(legacy))
        written = []
        real = usb_creator.USBDriveCreator._write_drive_file

        def spy(path, data, *a, **kw):
            written.append((Path(path).name, bytes(data)))
            return real(path, data, *a, **kw)

        with mock.patch.object(usb_creator.USBDriveCreator, "_write_drive_file", side_effect=spy):
            self._create()
        self.assertIn((self.creator.PREVIOUS_SALT_FILE, legacy), written)
        self.assertFalse(self.previous.exists())
        self.assertEqual(self._vault_files(), {"old.txt": b"from the old drive"})

    def test_a_cut_off_run_on_such_a_drive(self):
        self._create()
        self.salt.unlink()
        legacy = self.creator._LEGACY_FIXED_SALT
        unlocked = self.data / "unlocked"
        unlocked.mkdir(parents=True)
        (unlocked / "old.txt").write_bytes(b"from the old drive")
        self.creator._seal_and_clear(unlocked, self.vault, self._key(legacy))
        # cut off after the new salt was written
        self.previous.write_bytes(legacy)
        self.salt.write_bytes(os.urandom(32))
        self.assertTrue(self._create()["success"])
        self.assertEqual(self._vault_files(), {"old.txt": b"from the old drive"})

    def test_a_first_creation_writes_no_kept_copy(self):
        written = []
        real = usb_creator.USBDriveCreator._write_drive_file

        def spy(path, data, *a, **kw):
            written.append(Path(path).name)
            return real(path, data, *a, **kw)

        with mock.patch.object(usb_creator.USBDriveCreator, "_write_drive_file", side_effect=spy):
            self._create()
        self.assertNotIn(self.creator.PREVIOUS_SALT_FILE, written)

    def test_what_the_opener_returns(self):
        self._create()
        self._seal(FILES)
        salt = self.salt.read_bytes()
        password = usb_creator.SecureBytes(USB_PASSWORD.encode())
        cleartext, opened_with = self.creator._carried_workspace_vault(
            self.portable, password, dict(DRIVE_CONFIG), b"k" * 32, True
        )
        try:
            self.assertEqual(opened_with, salt)
            with tarfile.open(fileobj=cleartext, mode="r:") as archive:
                self.assertEqual(sorted(archive.getnames()), sorted(FILES))
        finally:
            self.creator._wipe_buffer(cleartext)
        # with the run's own key (the drive's salt is kept)
        cleartext, opened_with = self.creator._carried_workspace_vault(
            self.portable, password, dict(DRIVE_CONFIG), self._key(), False
        )
        self.creator._wipe_buffer(cleartext)
        self.assertIsNone(opened_with)
        self.vault.unlink()
        self.assertEqual(
            self.creator._carried_workspace_vault(
                self.portable, password, dict(DRIVE_CONFIG), b"k" * 32, True
            ),
            (None, None),
        )


class TestSealLeavesWhatChangedDuringTheRead(_Drive):
    def test_a_same_size_write_during_the_read(self):
        """The archive would hold a mix of old and new content: the seal stops
        (it used to seal the mix and leave the file; see test_residuals_hd_1410)."""
        self._create()
        unlocked = self.data / "unlocked"
        unlocked.mkdir(parents=True)
        (unlocked / "db.bin").write_bytes(b"A" * 4096)
        (unlocked / "other.txt").write_bytes(b"other")
        real_addfile = tarfile.TarFile.addfile

        def addfile_with_a_writer(archive, info, fileobj=None):
            if info.name == "db.bin":
                with open(unlocked / "db.bin", "r+b") as handle:
                    handle.write(b"B" * 4096)  # same size, in place
                later = os.stat(unlocked / "db.bin").st_mtime_ns + 5_000_000_000
                os.utime(unlocked / "db.bin", ns=(later, later))
            return real_addfile(archive, info, fileobj)

        sealed_before = self.vault.read_bytes()
        with mock.patch.object(tarfile.TarFile, "addfile", addfile_with_a_writer):
            with self.assertRaises(USBCreationError) as caught:
                self.creator._seal_and_clear(unlocked, self.vault, self._key())
        self.assertIn("changed while it was read", str(caught.exception))
        self.assertEqual(self.vault.read_bytes(), sealed_before)
        self.assertEqual((unlocked / "db.bin").read_bytes(), b"B" * 4096)
        self.assertTrue((unlocked / "other.txt").exists())

    def test_an_untouched_file_is_removed(self):
        self._create()
        count, left = self._seal(FILES)
        self.assertEqual((count, left), (2, 0))
        self.assertEqual(self._vault_files(), FILES)


class TestScryptRefusalNamesTheWayBack(unittest.TestCase):
    def test_text(self):
        import types

        args = types.SimpleNamespace(
            enable_scrypt=True,
            scrypt_rounds=1,
            scrypt_n=None,
            enable_argon2=False,
            enable_balloon=False,
            enable_randomx=False,
            enable_hkdf=False,
        )
        text = crypt_cli._derive_password_kdf_refusal(args)
        self.assertIn("--scrypt-n", text)
        if crypt_cli.DERIVE_PASSWORD_REFUSES_ZERO_ROUND_STAGES:
            self.assertIn("1.4.x", text)
        else:
            # measured: v1.4.9 derived the PBKDF2-fallback value here; this line
            # skips the stage the same way and derives that value
            self.assertIn("skipped here as well", text)


class TestRekeyPreFlightOnTheCommandLine(unittest.TestCase):
    ENV = {
        "OPENSSL_ENCRYPT_PASSWORD": PASSWORD.decode(),
        "OPENSSL_ENCRYPT_REKEY_PASSWORD": NEW_PASSWORD.decode(),
    }

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.src = os.path.join(self.tmp, "plain")
        with open(self.src, "wb") as handle:
            handle.write(b"gitlab#398\n")

    def _file(self, name, **kw):
        out = os.path.join(self.tmp, name)
        encrypt_file(
            self.src,
            out,
            PASSWORD,
            quiet=True,
            algorithm=EncryptionAlgorithm.AES_GCM,
            hash_config={"sha256": 2, "argon2": dict(TINY_ARGON2)},
            **kw,
        )
        return out

    def _with_slots(self):
        return self._file(
            "slots.enc",
            envelope=True,
            recovery_credentials=[{"type": "recovery_code", "code": generate_recovery_code()}],
        )

    def test_helper(self):
        refusal = crypt_cli._rekey_recovery_slot_refusal
        self.assertIsNone(refusal(self._file("plain.enc")))
        self.assertIsNone(refusal(self._file("bare.enc", envelope=True)))
        self.assertIn("--allow-drop-recovery", refusal(self._with_slots()))
        for odd in (None, 7, os.path.join(self.tmp, "missing"), self.tmp, self.src):
            self.assertIsNone(refusal(odd))

    def test_refused_before_a_password_is_asked_for_and_before_the_output_exists(self):
        source = self._with_slots()
        out = os.path.join(self.tmp, "new.enc")
        with mock.patch("getpass.getpass", side_effect=AssertionError("prompted")):
            with mock.patch.object(crypt_core, "rekey_file") as rekey:
                code, _stdout, err = _run_cli(["rekey", "-i", source, "-o", out])
        rekey.assert_not_called()
        self.assertEqual(code, 1, err)
        self.assertEqual(err.count("--allow-drop-recovery"), 1, err)
        self.assertIn("re-encrypts the file in full", err)
        self.assertFalse(os.path.exists(out))

    def test_json_mode_gets_an_error_document(self):
        source = self._with_slots()
        out = os.path.join(self.tmp, "new.enc")
        code, stdout, err = _run_cli(["rekey", "-i", source, "-o", out, "--json"], self.ENV)
        self.assertEqual(code, 1, err)
        document = json.loads(stdout.strip().splitlines()[-1])
        self.assertEqual(document["status"], "error")
        self.assertIn("--allow-drop-recovery", document["error"]["message"])
        self.assertFalse(os.path.exists(out))

    def test_with_the_confirmation_the_run_goes_on(self):
        source = self._with_slots()
        out = os.path.join(self.tmp, "new.enc")
        code, _stdout, err = _run_cli(
            ["rekey", "-i", source, "-o", out, "--algorithm", "aes-gcm", "--allow-drop-recovery"],
            self.ENV,
        )
        self.assertEqual(code, 0, err)
        self.assertNotIn(
            "wrapped_dek", crypt_core.extract_file_metadata(out)["metadata"]["encryption"]
        )

    def test_a_file_without_slots_is_not_stopped(self):
        source = self._file("bare.enc", envelope=True)
        out = os.path.join(self.tmp, "new.enc")
        code, _stdout, err = _run_cli(
            ["rekey", "-i", source, "-o", out, "--algorithm", "aes-gcm"], self.ENV
        )
        self.assertEqual(code, 0, err)
        self.assertIn("not an envelope file", err)


if __name__ == "__main__":
    unittest.main()
