#!/usr/bin/env python3
"""Residuals of gitlab#396 (gitlab#397).

1. The drive's key derivation fails closed: a configured chain that raises is
   never replaced by PBKDF2.
2. ``derive-password`` without a password-stretching stage: refused on 1.5,
   a warning on 1.4 (tested next to the other derive-password rules in
   test_residuals_395).
4. ``rekey`` of an envelope file that is re-encrypted in full says that the
   result is no envelope file, and refuses to drop recovery slots without a
   confirmation.
6. / 7. Re-creation says what is wrong when an old vault cannot be opened for
   a reason other than the password.
8. ``crypt.py seal`` removes exactly the files it sealed.
9. A loose file gives way to a carried one also when only case tells them
   apart.
12. A drive file the hash manifest cannot read stops the creation.
13. ``derive-password --enable-scrypt`` works without ``--scrypt-n``.
"""

import contextlib
import io
import json
import os
import shutil
import signal
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from openssl_encrypt.modules import crypt_cli, crypt_core
from openssl_encrypt.modules.crypt_core import EncryptionAlgorithm, decrypt_file, encrypt_file
from openssl_encrypt.modules.crypt_errors import RekeyError
from openssl_encrypt.modules.portable_media import usb_creator
from openssl_encrypt.modules.portable_media.usb_creator import USBCreationError
from openssl_encrypt.modules.recovery_slots import generate_recovery_code

USB_PASSWORD = "Usb-397-Master-Password!"
PASSWORD = b"Residuals-397-Strong-Password!"
NEW_PASSWORD = b"Residuals-397-Other-Password!"
PLAINTEXT = b"gitlab#397\n"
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
TINY_CONFIG = {"sha256": 2, "argon2": dict(TINY_ARGON2)}
POSIX = os.name == "posix"
NOT_ROOT = POSIX and hasattr(os, "geteuid") and os.geteuid() != 0


def _config():
    return json.loads(json.dumps(TINY_CONFIG))


def _drive_config():
    # hash rounds only: what the drive's key derivation runs (gitlab#399)
    return {"sha256": 2}


@contextlib.contextmanager
def _deadline(seconds=60):
    if not hasattr(signal, "SIGALRM"):
        yield
        return

    def _expired(*_):
        raise AssertionError("the call blocked")

    previous = signal.signal(signal.SIGALRM, _expired)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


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
        self.vault = self.data / self.creator.VAULT_FILENAME

    def _create(self, password=USB_PASSWORD, **kw):
        kw.setdefault("force", True)
        kw.setdefault("hash_config", _drive_config())
        with mock.patch.object(self.creator, "_copy_openssl_encrypt_project", return_value={}):
            return self.creator.create_portable_usb(str(self.usb), password, **kw)

    def _key(self, config=None):
        return self.creator._derive_encryption_key(
            usb_creator.SecureBytes(USB_PASSWORD.encode()),
            _drive_config() if config is None else config,
            self.salt.read_bytes(),
        )

    def _seal(self, files):
        unlocked = self.data / "unlocked"
        for name, content in files.items():
            target = unlocked / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
        return self.creator._seal_and_clear(unlocked, self.vault, self._key())

    def _vault_files(self, config=None):
        dest = self.tmp / f"out-{len(list(self.tmp.iterdir()))}"
        self.creator._unlock_workspace_vault(self.vault, dest, self._key(config))
        return {
            p.relative_to(dest).as_posix(): p.read_bytes() for p in dest.rglob("*") if p.is_file()
        }


# --------------------------------------------------------------------------
# 1. the drive's key derivation fails closed
# --------------------------------------------------------------------------


# The 1.4 line keeps the PBKDF2 stand-in when an existing drive is OPENED
# (existing drives must keep opening); the 1.5 line fails closed there too.
FALLBACK_ON_READ = getattr(usb_creator.USBDriveCreator, "LEGACY_PBKDF2_FALLBACK_ON_READ", False)


class TestDriveKeyDerivationFailsClosed(_Drive):
    PW = usb_creator.SecureBytes(USB_PASSWORD.encode())

    def test_a_chain_that_raises_is_not_replaced_by_pbkdf2(self):
        with mock.patch.object(
            crypt_core, "multi_hash_password", side_effect=RuntimeError("detail: secret-ish")
        ):
            with mock.patch.object(self.creator, "_derive_key_pbkdf2_fallback") as fallback:
                with self.assertRaises(USBCreationError) as ctx:
                    self.creator._derive_encryption_key(self.PW, _drive_config(), b"s" * 32)
        fallback.assert_not_called()
        self.assertIn("RuntimeError", str(ctx.exception))
        self.assertNotIn("secret-ish", str(ctx.exception))

    def test_an_import_error_is_no_reason_either(self):
        with mock.patch.dict(sys.modules, {"openssl_encrypt.modules.crypt_core": None}):
            with mock.patch.object(self.creator, "_derive_key_pbkdf2_fallback") as fallback:
                with self.assertRaises(USBCreationError):
                    self.creator._derive_encryption_key(self.PW, _drive_config(), b"s" * 32)
        fallback.assert_not_called()

    def test_without_a_configuration_pbkdf2_is_still_the_derivation(self):
        key = self.creator._derive_encryption_key(self.PW, None, b"s" * 32)
        self.assertEqual(len(key), self.creator.KEY_LENGTH)
        self.assertEqual(
            bytes(key), bytes(self.creator._derive_key_pbkdf2_fallback(self.PW, b"s" * 32))
        )

    def test_the_configured_chain_still_derives(self):
        first = self.creator._derive_encryption_key(self.PW, _drive_config(), b"s" * 32)
        again = self.creator._derive_encryption_key(self.PW, _drive_config(), b"s" * 32)
        self.assertEqual(bytes(first), bytes(again))
        self.assertNotEqual(
            bytes(first), bytes(self.creator._derive_key_pbkdf2_fallback(self.PW, b"s" * 32))
        )

    def test_create_usb_stops_and_writes_no_salt(self):
        with mock.patch.object(crypt_core, "multi_hash_password", side_effect=RuntimeError("x")):
            with self.assertRaises(USBCreationError):
                self._create()
        self.assertFalse(self.salt.exists())
        self.assertFalse(self.vault.exists())

    def test_opening_an_existing_drive_when_the_chain_fails(self):
        """1.5: no weaker key is ever tried. 1.4: the drive opens the way
        releases up to 1.4.9 opened it (PBKDF2), and says so."""
        self._create()
        err = io.StringIO()
        with mock.patch.object(crypt_core, "multi_hash_password", side_effect=RuntimeError("x")):
            with mock.patch.object(
                self.creator,
                "_derive_key_pbkdf2_fallback",
                wraps=self.creator._derive_key_pbkdf2_fallback,
            ) as fallback:
                with contextlib.redirect_stderr(err):
                    try:
                        result = self.creator.verify_usb_integrity(
                            str(self.usb), USB_PASSWORD, _drive_config()
                        )
                    except USBCreationError:
                        result = {"integrity_ok": False}
        # this drive was sealed under the real chain, so PBKDF2 cannot open it
        self.assertFalse(result.get("integrity_ok"))
        if FALLBACK_ON_READ:
            fallback.assert_called()
            self.assertIn("PBKDF2 instead", err.getvalue())
        else:
            fallback.assert_not_called()

    @unittest.skipUnless(FALLBACK_ON_READ, "the 1.5 line fails closed when opening too")
    def test_a_drive_sealed_through_the_old_fallback_still_opens(self):
        """What releases up to 1.4.9 did when the chain raised at creation:
        the drive was sealed under PBKDF2. It must keep opening on the 1.4 line."""
        real = usb_creator.USBDriveCreator._derive_encryption_key

        def as_1_4_9(creator, password, hash_config=None, salt=None, opening=False):
            if hash_config is None:
                return real(creator, password, hash_config, salt)
            return creator._derive_key_pbkdf2_fallback(password, salt)

        with mock.patch.object(usb_creator.USBDriveCreator, "_derive_encryption_key", as_1_4_9):
            self._create()
        err = io.StringIO()
        with mock.patch.object(crypt_core, "multi_hash_password", side_effect=RuntimeError("x")):
            with contextlib.redirect_stderr(err):
                result = self.creator.verify_usb_integrity(
                    str(self.usb), USB_PASSWORD, _drive_config()
                )
        self.assertTrue(result["integrity_ok"], result)
        self.assertIn("WARNING", err.getvalue())

    def test_creating_never_takes_the_stand_in(self):
        with mock.patch.object(crypt_core, "multi_hash_password", side_effect=RuntimeError("x")):
            with mock.patch.object(self.creator, "_derive_key_pbkdf2_fallback") as fallback:
                with self.assertRaises(USBCreationError):
                    self._create()
        fallback.assert_not_called()


# --------------------------------------------------------------------------
# 4. rekey of an envelope file that leaves the header-only path
# --------------------------------------------------------------------------


class _Files(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.src = os.path.join(self.tmp, "plain")
        with open(self.src, "wb") as fh:
            fh.write(PLAINTEXT)

    def _out(self, name):
        return os.path.join(self.tmp, name)

    def _encrypted(self, name, **kw):
        out = self._out(name)
        kw.setdefault("algorithm", EncryptionAlgorithm.AES_GCM)
        kw.setdefault("hash_config", _config())
        encrypt_file(self.src, out, PASSWORD, quiet=True, **kw)
        return out

    def _with_slots(self, name="slots.enc"):
        self.code = generate_recovery_code()
        return self._encrypted(
            name,
            envelope=True,
            recovery_credentials=[{"type": "recovery_code", "code": self.code}],
        )

    @staticmethod
    def _encryption(path):
        return crypt_core.extract_file_metadata(path)["metadata"]["encryption"]

    def _plain(self, path, password):
        decrypt_file(path, path + ".dec", password, quiet=True)
        with open(path + ".dec", "rb") as fh:
            return fh.read()

    def _rekey(self, source, out, **kw):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            result = crypt_core.rekey_file(source, out, PASSWORD, NEW_PASSWORD, **kw)
        return result, err.getvalue()


class TestRekeySourceClassification(_Files):
    def test_plain_file(self):
        plain = self._encrypted("plain.enc")
        self.assertIsNone(
            crypt_core._rekey_source_recovery_slots(crypt_core.extract_file_metadata(plain))
        )

    def test_envelope_without_and_with_slots(self):
        bare = self._encrypted("bare.enc", envelope=True)
        self.assertIs(
            crypt_core._rekey_source_recovery_slots(crypt_core.extract_file_metadata(bare)), False
        )
        slots = self._with_slots()
        self.assertIs(
            crypt_core._rekey_source_recovery_slots(crypt_core.extract_file_metadata(slots)), True
        )

    def test_header_shapes(self):
        check = crypt_core._rekey_source_recovery_slots
        for meta in (None, {}, {"metadata": None}, {"metadata": {"encryption": []}}):
            self.assertIsNone(check(meta))
        enc = {"wrapped_dek": "AA=="}
        self.assertIs(check({"metadata": {"encryption": dict(enc)}}), False)
        self.assertIs(check({"metadata": {"encryption": dict(enc, dek_slot_count=0)}}), False)
        self.assertIs(check({"metadata": {"encryption": dict(enc, dek_slot_count=2)}}), True)
        self.assertIs(check({"metadata": {"encryption": dict(enc, dek_slots=[{}])}}), True)
        # a count that is no real count is no reason to stop; a list is
        self.assertIs(check({"metadata": {"encryption": dict(enc, dek_slot_count=True)}}), False)


class TestRekeyOfAnEnvelopeFile(_Files):
    FULL = {"hash_config": {"sha256": 3, "argon2": dict(TINY_ARGON2)}}  # leaves the fast path

    def test_slots_are_not_dropped_without_a_confirmation(self):
        source = self._with_slots()
        before = Path(source).read_bytes()
        err = io.StringIO()
        with mock.patch.object(crypt_core, "decrypt_file") as decrypt:
            with contextlib.redirect_stderr(err):
                with self.assertRaises(RekeyError) as ctx:
                    crypt_core.rekey_file(
                        source,
                        self._out("new.enc"),
                        PASSWORD,
                        NEW_PASSWORD,
                        quiet=True,
                        **self.FULL,
                    )
        decrypt.assert_not_called()
        # the error type shows no details outside debug mode: it is printed too
        self.assertIn("--allow-drop-recovery", err.getvalue())
        self.assertIn("--allow-drop-recovery", str(ctx.exception))
        self.assertIn("add-recovery", str(ctx.exception))
        self.assertFalse(os.path.exists(self._out("new.enc")))
        self.assertEqual(Path(source).read_bytes(), before)

    def test_the_refusal_does_not_depend_on_the_old_password(self):
        source = self._with_slots()
        with self.assertRaises(RekeyError) as ctx:
            crypt_core.rekey_file(
                source, None, b"not the password", NEW_PASSWORD, quiet=True, **self.FULL
            )
        self.assertIn("--allow-drop-recovery", str(ctx.exception))

    def test_with_the_confirmation(self):
        source = self._with_slots()
        out = self._out("new.enc")
        result, err = self._rekey(source, out, allow_drop_recovery=True, **self.FULL)
        self.assertTrue(result)
        self.assertIn("not an envelope file", err)
        self.assertIn("recovery slots are dropped", err)
        self.assertNotIn("wrapped_dek", self._encryption(out))
        self.assertEqual(self._plain(out, NEW_PASSWORD), PLAINTEXT)

    def test_an_envelope_file_without_slots_gets_the_note_only(self):
        source = self._encrypted("bare.enc", envelope=True)
        out = self._out("new.enc")
        result, err = self._rekey(source, out, **self.FULL)
        self.assertTrue(result)
        self.assertIn("not an envelope file", err)
        self.assertNotIn("dropped", err)
        self.assertNotIn("wrapped_dek", self._encryption(out))
        result, err = self._rekey(source, self._out("quiet.enc"), quiet=True, **self.FULL)
        self.assertNotIn("envelope", err)

    def test_the_header_only_path_keeps_the_slots_and_says_nothing(self):
        source = self._with_slots()
        out = self._out("fast.enc")
        result, err = self._rekey(source, out)
        self.assertTrue(result)
        self.assertIn("fast-path", err)
        self.assertNotIn("not an envelope file", err)
        enc = self._encryption(out)
        self.assertIn("wrapped_dek", enc)
        self.assertEqual(len(enc["dek_slots"]), 1)
        # ... and the recovery code still opens the rekeyed file
        self.assertEqual(
            bytes(
                decrypt_file(
                    out,
                    None,
                    None,
                    quiet=True,
                    recovery_code=self.code,
                )
            ),
            PLAINTEXT,
        )

    def test_a_plain_file_is_not_bothered(self):
        source = self._encrypted("plain.enc")
        result, err = self._rekey(source, self._out("new.enc"), **self.FULL)
        self.assertTrue(result)
        self.assertNotIn("envelope", err)

    def test_command_line(self):
        source = self._with_slots()
        env = {
            "OPENSSL_ENCRYPT_PASSWORD": PASSWORD.decode(),
            "OPENSSL_ENCRYPT_REKEY_PASSWORD": NEW_PASSWORD.decode(),
        }
        base = ["rekey", "-i", source, "-o", self._out("cli.enc"), "--algorithm", "aes-gcm-siv"]
        code, _out, err = _run_cli(base, env)
        if "rekey password" in err.lower() or "new password" in err.lower():
            self.skipTest("the rekey password cannot be passed by environment here")
        self.assertNotEqual(code, 0, err)
        self.assertIn("--allow-drop-recovery", err)
        self.assertFalse(os.path.exists(self._out("cli.enc")))
        code, _out, err = _run_cli([*base, "--allow-drop-recovery"], env)
        self.assertEqual(code, 0, err)
        self.assertNotIn("wrapped_dek", self._encryption(self._out("cli.enc")))


# --------------------------------------------------------------------------
# 6. / 7. re-creation says what is wrong
# --------------------------------------------------------------------------


class TestVaultRefusalsSayWhatIsWrong(_Drive):
    @unittest.skipUnless(POSIX, "needs FIFOs")
    def test_a_salt_that_is_no_regular_file(self):
        self._create()
        self.salt.unlink()
        os.mkfifo(self.salt)
        with _deadline():
            with self.assertRaises(USBCreationError) as ctx:
                self._create()
        self.assertIn("salt file", str(ctx.exception))
        self.assertNotIn("does not open with this password", str(ctx.exception))

    def test_a_key_derivation_that_fails(self):
        self._create()
        with mock.patch.object(crypt_core, "multi_hash_password", side_effect=RuntimeError("x")):
            with self.assertRaises(USBCreationError) as ctx:
                self._create()
        self.assertIn("key derivation failed", str(ctx.exception))

    def test_the_wrong_password_is_still_named_as_such(self):
        self._create()
        with self.assertRaises(USBCreationError) as ctx:
            self._create(password="Another-397-Master-Password!")
        self.assertIn("does not open with this password", str(ctx.exception))

    def test_an_unknown_outcome_puts_the_previous_salt_on_record(self):
        """The vault cannot be examined after a failed write: the new salt is
        kept (the safe side) and the old one is logged - it is no secret."""
        self._create()
        salt = self.salt.read_bytes()
        real = self.creator._file_identity
        calls = []

        def identity(path):
            calls.append(path)
            return real(path) if len(calls) == 1 else None

        with mock.patch.object(self.creator, "_file_identity", side_effect=identity):
            with mock.patch.object(
                self.creator, "_commit_workspace_vault", side_effect=OSError(5, "I/O error")
            ):
                with self.assertLogs(usb_creator.logger, level="ERROR") as logs:
                    with self.assertRaises(USBCreationError):
                        self._create()
        self.assertTrue(any(salt.hex() in line for line in logs.output), logs.output)
        self.assertNotEqual(self.salt.read_bytes(), salt)


# --------------------------------------------------------------------------
# 8. seal removes exactly what it sealed
# --------------------------------------------------------------------------


class TestSealAndClear(_Drive):
    FILES = {"notes.txt": b"notes", "keys/id.pem": b"key", "README.txt": b"the user's own"}

    def test_everything_sealed_is_removed_and_the_directory_is_gone(self):
        self._create()
        count, left = self._seal(self.FILES)
        self.assertEqual((count, left), (3, 0))
        self.assertFalse((self.data / "unlocked").exists())
        self.assertEqual(self._vault_files(), self.FILES)

    def test_a_file_created_during_the_seal_is_left(self):
        self._create()
        unlocked = self.data / "unlocked"
        real = self.creator._commit_workspace_vault

        def commit_then_a_new_file_appears(vault_path, blob):
            confirmed = real(vault_path, blob)
            (unlocked / "keys" / "late.txt").write_bytes(b"written after the walk")
            return confirmed

        with mock.patch.object(
            self.creator, "_commit_workspace_vault", side_effect=commit_then_a_new_file_appears
        ):
            count, left = self._seal(self.FILES)
        self.assertEqual((count, left), (3, 1))
        self.assertEqual((unlocked / "keys" / "late.txt").read_bytes(), b"written after the walk")
        self.assertFalse((unlocked / "notes.txt").exists())
        self.assertNotIn("keys/late.txt", self._vault_files())

    def test_a_file_replaced_during_the_seal_is_left(self):
        self._create()
        unlocked = self.data / "unlocked"
        real = self.creator._commit_workspace_vault

        def commit_then_replace(vault_path, blob):
            confirmed = real(vault_path, blob)
            (unlocked / "notes.txt").unlink()
            (unlocked / "notes.txt").write_bytes(b"a newer version")
            return confirmed

        with mock.patch.object(
            self.creator, "_commit_workspace_vault", side_effect=commit_then_replace
        ):
            count, left = self._seal(self.FILES)
        self.assertEqual(count, 3)
        if os.lstat(unlocked / "notes.txt").st_ino:
            self.assertEqual(left, 1)
            self.assertEqual((unlocked / "notes.txt").read_bytes(), b"a newer version")

    def test_a_file_written_to_during_the_seal_is_left(self):
        """Same file, other content: what the vault holds is the old version."""
        self._create()
        unlocked = self.data / "unlocked"
        real = self.creator._commit_workspace_vault

        def commit_then_append(vault_path, blob):
            confirmed = real(vault_path, blob)
            with open(unlocked / "notes.txt", "ab") as handle:
                handle.write(b" - and a line written after the read")
            return confirmed

        with mock.patch.object(
            self.creator, "_commit_workspace_vault", side_effect=commit_then_append
        ):
            count, left = self._seal(self.FILES)
        self.assertEqual((count, left), (3, 1))
        self.assertTrue((unlocked / "notes.txt").read_bytes().startswith(b"notes - and a line"))
        self.assertEqual(self._vault_files()["notes.txt"], b"notes")

    def test_a_junction_is_neither_entered_nor_removed(self):
        """Windows: a directory to S_ISDIR that is a reparse point."""
        import types

        self._create()
        unlocked = self.data / "unlocked"
        (unlocked / "junction").mkdir(parents=True)
        (unlocked / "junction" / "elsewhere.txt").write_bytes(b"another tree")
        target = str(unlocked / "junction")
        real_lstat = os.lstat

        def fake_lstat(path, *a, **kw):
            result = real_lstat(path, *a, **kw)
            if str(path) == target:
                return types.SimpleNamespace(
                    st_mode=result.st_mode,
                    st_ino=result.st_ino,
                    st_dev=result.st_dev,
                    st_size=result.st_size,
                    st_mtime_ns=result.st_mtime_ns,
                    st_file_attributes=0x400,
                    st_reparse_tag=0xA0000003,
                )
            return result

        (unlocked / "a.txt").write_bytes(b"a")
        with mock.patch.object(
            usb_creator.USBDriveCreator, "_walks_by_descriptor", return_value=False
        ), mock.patch.object(usb_creator.os, "lstat", side_effect=fake_lstat):
            count, left = self.creator._seal_and_clear(unlocked, self.vault, self._key())
        self.assertEqual((count, left), (1, 1))
        self.assertEqual((unlocked / "junction" / "elsewhere.txt").read_bytes(), b"another tree")
        self.assertFalse((unlocked / "a.txt").exists())

    @unittest.skipUnless(POSIX, "needs symlinks and FIFOs")
    def test_what_is_no_regular_file_is_left(self):
        self._create()
        unlocked = self.data / "unlocked"
        unlocked.mkdir(parents=True)
        outside = self.tmp / "outside.txt"
        outside.write_bytes(b"host file")
        os.mkfifo(unlocked / "pipe")
        os.symlink(outside, unlocked / "link")
        with _deadline():
            count, left = self._seal({"a.txt": b"a"})
        self.assertEqual((count, left), (1, 2))
        self.assertTrue(stat.S_ISFIFO(os.lstat(unlocked / "pipe").st_mode))
        self.assertTrue(os.path.islink(unlocked / "link"))
        self.assertEqual(outside.read_bytes(), b"host file")

    @unittest.skipUnless(NOT_ROOT, "needs file modes")
    def test_a_seal_that_fails_removes_nothing(self):
        self._create()
        unlocked = self.data / "unlocked"
        (unlocked).mkdir(parents=True)
        (unlocked / "a.txt").write_bytes(b"a")
        locked = unlocked / "locked.txt"
        locked.write_bytes(b"x")
        locked.chmod(0)
        self.addCleanup(lambda: locked.exists() and locked.chmod(0o600))
        sealed = self.vault.read_bytes()
        with self.assertRaises(USBCreationError):
            self.creator._seal_and_clear(unlocked, self.vault, self._key())
        self.assertEqual((unlocked / "a.txt").read_bytes(), b"a")
        self.assertEqual(self.vault.read_bytes(), sealed)

    def test_the_drive_script_uses_it(self):
        self._create()
        script = (self.portable / "crypt.py").read_text(encoding="utf-8")
        compile(script, "crypt.py", "exec")
        self.assertIn("creator._seal_and_clear(unlocked, vault_path, key)", script)
        self.assertNotIn("rmtree(unlocked", script)
        self.assertNotIn("{{", script)

    def test_the_drive_script_when_the_key_derivation_fails(self):
        """1.5: refused with a message, no traceback. 1.4: the PBKDF2 stand-in is
        tried (an existing drive keeps opening); this drive was sealed under the
        real chain, so it ends in the ordinary 'does not open' refusal."""
        drive_config = {"sha256": 1000}
        self._create(hash_config=dict(drive_config))
        script = (self.portable / "crypt.py").read_text(encoding="utf-8")
        namespace = {"__name__": "drive_script", "__file__": str(self.portable / "crypt.py")}
        saved_path = list(sys.path)
        err = io.StringIO()
        try:
            exec(compile(script, "crypt.py", "exec"), namespace)  # nosec B102 - own output
            with mock.patch.dict(os.environ, {"CRYPT_PASSWORD": USB_PASSWORD}):
                with mock.patch.object(
                    crypt_core, "multi_hash_password", side_effect=RuntimeError("detail")
                ):
                    with contextlib.redirect_stderr(err), _deadline(120):
                        with self.assertRaises(SystemExit) as ctx:
                            namespace["_load_workspace_key"](self.portable)
        finally:
            sys.path[:] = saved_path
        self.assertEqual(ctx.exception.code, 1)
        self.assertNotIn("detail", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())
        if FALLBACK_ON_READ:
            self.assertIn("PBKDF2 instead", err.getvalue())
        else:
            self.assertIn("refusing to fall back to PBKDF2", err.getvalue())

    def test_the_drive_script_seals_and_reports(self):
        # a configuration the drive's own (bounded) hash_config.json check accepts
        drive_config = {"sha256": 1000}
        self._create(hash_config=dict(drive_config))
        unlocked = self.data / "unlocked"
        (unlocked / "sub").mkdir(parents=True)
        (unlocked / "sub" / "a.txt").write_bytes(b"a")
        script = (self.portable / "crypt.py").read_text(encoding="utf-8")
        namespace = {"__name__": "drive_script", "__file__": str(self.portable / "crypt.py")}
        saved_path = list(sys.path)
        err = io.StringIO()
        try:
            exec(compile(script, "crypt.py", "exec"), namespace)  # nosec B102 - own output
            with mock.patch.dict(os.environ, {"CRYPT_PASSWORD": USB_PASSWORD}):
                with contextlib.redirect_stderr(err), _deadline(120):
                    namespace["run_seal"](self.portable, self.data)
        finally:
            sys.path[:] = saved_path
        self.assertIn("Sealed 1 file(s)", err.getvalue())
        self.assertNotIn("were not sealed", err.getvalue())
        self.assertFalse(unlocked.exists())
        self.assertEqual(self._vault_files(dict(drive_config)), {"sub/a.txt": b"a"})


# --------------------------------------------------------------------------
# 9. case
# --------------------------------------------------------------------------


class TestCarriedNamesAndCase(_Drive):
    def test_a_loose_file_that_differs_only_in_case_gives_way(self):
        self._create()
        self._seal({"Notes.txt": b"sealed", "Dir/inner.txt": b"inner"})
        (self.data / "notes.txt").write_bytes(b"loose, other case")
        (self.data / "dir").write_bytes(b"loose file, a carried directory in another case")
        with self.assertLogs(usb_creator.logger, level="WARNING") as logs:
            self._create()
        self.assertEqual(self._vault_files(), {"Notes.txt": b"sealed", "Dir/inner.txt": b"inner"})
        self.assertEqual((self.data / "notes.txt").read_bytes(), b"loose, other case")
        self.assertTrue(any("without regard to case" in line for line in logs.output))

    def test_a_vault_that_holds_both_cases_is_carried_as_it_is(self):
        """Sealed on a case-sensitive file system: both are the user's files."""
        self._create()
        both = {"Notes.txt": b"upper", "notes.txt": b"lower"}
        unlocked = self.data / "unlocked"
        unlocked.mkdir(parents=True)
        for name, content in both.items():
            (unlocked / name).write_bytes(content)
        if len(list(unlocked.iterdir())) != 2:
            self.skipTest("case-insensitive file system")
        self.creator._seal_and_clear(unlocked, self.vault, self._key())
        self._create()
        self.assertEqual(self._vault_files(), both)

    def test_loose_files_alone_are_not_compared_folded(self):
        source = self.tmp / "ws"
        source.mkdir()
        (source / "A.txt").write_bytes(b"1")
        (source / "a.txt").write_bytes(b"2")
        if len(list(source.iterdir())) != 2:
            self.skipTest("case-insensitive file system")
        _blob, count = self.creator._build_workspace_vault(source, b"k" * 32)
        self.assertEqual(count, 2)


# --------------------------------------------------------------------------
# 12. manifest
# --------------------------------------------------------------------------


class TestManifestDoesNotLeaveFilesOut(_Drive):
    def test_a_file_that_cannot_be_read_fails_the_manifest(self):
        self.portable.mkdir(parents=True)
        (self.portable / "tool.py").write_bytes(b"print('tool')\n")
        (self.portable / "big.py").write_bytes(b"x" * 64)
        with mock.patch.object(usb_creator.USBDriveCreator, "_MAX_HASH_BYTES", 16):
            with mock.patch("openssl_encrypt.modules.crypt_core.encrypt_file") as encrypt:
                result = self.creator._create_hash_manifest(
                    self.portable, USB_PASSWORD, _drive_config()
                )
        encrypt.assert_not_called()
        self.assertFalse(result.get("created"), result)

    def test_create_usb_stops(self):
        self.portable.mkdir(parents=True)
        (self.portable / "big.py").write_bytes(b"x" * 64)
        with mock.patch.object(usb_creator.USBDriveCreator, "_MAX_HASH_BYTES", 16):
            with self.assertRaises(USBCreationError):
                self._create()


# --------------------------------------------------------------------------
# 13. scrypt default
# --------------------------------------------------------------------------


class TestDerivePasswordScryptCostFactor(unittest.TestCase):
    """v1.4.9 (measured on the tag) skipped an enabled scrypt stage without
    --scrypt-n silently; later the run ended in an internal error. A default
    would derive a third value without a word, so it is a refusal that says
    what to do."""

    BASE = ["--quiet", "derive-password", "--force-password", "--salt", SALT_HEX]
    ENV = {"OPENSSL_ENCRYPT_PASSWORD": PASSWORD.decode()}

    def test_scrypt_without_n(self):
        """1.5: refused with a reason. 1.4: the stage is skipped as on 1.4.9, so
        the value is the one 1.4.9 derived for this command line - the same as
        for the stage without rounds - and a warning says so."""
        argv = [*self.BASE, "--sha256-rounds", "2", "--enable-scrypt", "--scrypt-rounds", "1"]
        if crypt_cli.DERIVE_PASSWORD_REFUSES_ZERO_ROUND_STAGES:
            with mock.patch.object(crypt_core, "generate_key") as derive:
                code, out, err = _run_cli(argv, self.ENV)
            derive.assert_not_called()
            self.assertEqual((code, out), (1, ""), err)
        else:
            code, out, err = _run_cli(argv, self.ENV)
            self.assertEqual(code, 0, err)
            self.assertIn("WARNING:", err)
            _code, zero_round, _err = _run_cli(
                [*self.BASE, "--sha256-rounds", "2", "--enable-scrypt"], self.ENV
            )
            self.assertEqual(out, zero_round)
        self.assertIn("--scrypt-n", err)
        self.assertNotIn("NoneType", err)

    def test_with_n_it_derives(self):
        code, out, err = _run_cli(
            [
                *self.BASE,
                "--sha256-rounds",
                "2",
                "--enable-scrypt",
                "--scrypt-rounds",
                "1",
                "--scrypt-n",
                "16384",
            ],
            self.ENV,
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(len(out.strip()), 64)


class TestWhatStretches(unittest.TestCase):
    @staticmethod
    def _args(**kw):
        import types

        base = dict(
            enable_argon2=False,
            enable_scrypt=False,
            enable_balloon=False,
            enable_randomx=False,
            enable_hkdf=False,
            argon2_rounds=0,
            scrypt_rounds=0,
            balloon_rounds=0,
            randomx_rounds=0,
            hkdf_rounds=1,
        )
        base.update(kw)
        return types.SimpleNamespace(**base)

    def test_a_stage_with_real_rounds(self):
        stretches = crypt_cli._derive_password_stretches
        self.assertFalse(stretches(self._args()))
        self.assertFalse(stretches(self._args(enable_hkdf=True)))
        self.assertTrue(stretches(self._args(enable_argon2=True, argon2_rounds=1)))
        self.assertTrue(
            stretches(
                self._args(enable_hkdf=True, hkdf_rounds=0, enable_balloon=True, balloon_rounds=2)
            )
        )

    def test_stages_that_do_not_run(self):
        """A zero-round argon2 / scrypt / balloon stage alone is replaced by the
        PBKDF2 fallback of the 1.4 line; a zero-round randomx or hkdf stage is not."""
        stretches = crypt_cli._derive_password_stretches
        self.assertTrue(stretches(self._args(enable_argon2=True)))
        self.assertTrue(stretches(self._args(enable_scrypt=True, enable_balloon=True)))
        self.assertFalse(stretches(self._args(enable_randomx=True)))
        self.assertFalse(stretches(self._args(enable_hkdf=True, hkdf_rounds=0)))
        self.assertFalse(stretches(self._args(enable_argon2=True, enable_randomx=True)))

    def test_the_1_4_line_warns_about_both(self):
        if crypt_cli.DERIVE_PASSWORD_REFUSES_ZERO_ROUND_STAGES:
            self.skipTest("the 1.5 line refuses")
        code, _out, err = _run_cli(
            [
                "--quiet",
                "derive-password",
                "--force-password",
                "--salt",
                SALT_HEX,
                "--sha256-rounds",
                "2",
                "--enable-hkdf",
                "--hkdf-rounds",
                "0",
            ],
            {"OPENSSL_ENCRYPT_PASSWORD": PASSWORD.decode()},
        )
        self.assertEqual(code, 0, err)
        self.assertIn("--hkdf-rounds 1", err)
        self.assertIn("password-stretching stage", err)


if __name__ == "__main__":
    unittest.main()
