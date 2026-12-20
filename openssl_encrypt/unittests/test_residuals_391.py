#!/usr/bin/env python3
"""Residuals of gitlab#390 (gitlab#391).

1. The drive's ``config/salt.bin`` is read as a regular file only: a symbolic
   link, a FIFO or an oversized file there is refused (verify / unlock) or
   replaced by a fresh salt (creation) instead of being followed or blocking.
2. Sequential chain: an enabled argon2 / balloon / scrypt / hkdf / randomx
   stage whose ``rounds`` is not an integer >= 1 would run zero times while
   the file records it as enabled; new encryption refuses it.
3. FORMAT.md has a worked vector for a sequential hkdf stage with 3 rounds.
4. A directory of the installation that is a Windows reparse point (junction)
   is refused like a symbolic link.
5. The workspace vault is extracted without following a link planted in the
   destination.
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
import types
import unittest
from pathlib import Path
from unittest import mock

from openssl_encrypt.modules import crypt_cli, crypt_core
from openssl_encrypt.modules.crypt_core import EncryptionAlgorithm, decrypt_file, encrypt_file
from openssl_encrypt.modules.portable_media import usb_creator
from openssl_encrypt.modules.portable_media.usb_creator import USBCreationError

USB_PASSWORD = "Usb-391-Master-Password!"
PASSWORD = b"Residuals-391-Strong-Password!"
PLAINTEXT = b"gitlab#391\n"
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
SPEC_DIR = Path(__file__).parent / "testfiles" / "format_spec"


@contextlib.contextmanager
def _deadline(seconds=20):
    """Fail instead of hanging when a read blocks on a FIFO."""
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


class _Drive(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.usb = self.tmp / "usb"
        self.usb.mkdir()
        self.creator = usb_creator.USBDriveCreator()
        self.portable = self.usb / self.creator.PORTABLE_DIR
        self.salt = self.portable / self.creator.CONFIG_DIR / self.creator.SALT_FILE

    def _create(self, **kw):
        kw.setdefault("force", True)
        # the default profile's KDF chain takes minutes; these tests are about files
        kw.setdefault("hash_config", {"sha256": 2, "argon2": dict(TINY_ARGON2)})
        with mock.patch.object(self.creator, "_copy_openssl_encrypt_project", return_value={}):
            return self.creator.create_portable_usb(str(self.usb), USB_PASSWORD, **kw)

    def _plant(self, kind):
        self.salt.parent.mkdir(parents=True, exist_ok=True)
        if self.salt.is_symlink() or self.salt.exists():
            self.salt.unlink()
        if kind == "fifo":
            os.mkfifo(self.salt)
        elif kind == "link":
            target = self.tmp / "outside-salt"
            target.write_bytes(b"A" * 32)
            os.symlink(target, self.salt)
        elif kind == "dangling":
            os.symlink(self.tmp / "nowhere", self.salt)
        elif kind == "huge":
            self.salt.write_bytes(b"B" * (usb_creator.USBDriveCreator._MAX_SALT_BYTES + 1))
        elif kind == "directory":
            self.salt.mkdir()


class TestSaltIsReadAsARegularFile(_Drive):
    def test_an_ordinary_salt_is_loaded(self):
        self._create()
        salt = self.salt.read_bytes()
        self.assertEqual(len(salt), self.creator.SALT_LENGTH)
        self.assertEqual(self.creator._load_or_create_salt(self.portable, create=False), salt)

    def test_a_drive_without_salt_file_keeps_the_legacy_salt(self):
        self.portable.mkdir()
        self.assertEqual(
            self.creator._load_or_create_salt(self.portable, create=False),
            self.creator._LEGACY_FIXED_SALT,
        )

    def test_a_short_salt_is_still_treated_as_unsalted(self):
        self.salt.parent.mkdir(parents=True)
        self.salt.write_bytes(b"short")
        self.assertEqual(
            self.creator._load_or_create_salt(self.portable, create=False),
            self.creator._LEGACY_FIXED_SALT,
        )

    @unittest.skipUnless(POSIX, "FIFO / symbolic links")
    def test_verify_side_refuses_what_is_no_regular_file(self):
        for kind in ("fifo", "link", "dangling", "huge", "directory"):
            with self.subTest(kind=kind):
                self._plant(kind)
                with _deadline():
                    with self.assertRaises(USBCreationError) as ctx:
                        self.creator._load_or_create_salt(self.portable, create=False)
                self.assertIn("salt", str(ctx.exception))
                if kind == "directory":
                    self.salt.rmdir()

    @unittest.skipUnless(POSIX, "FIFO / symbolic links")
    def test_verify_usb_reports_failure_and_does_not_hang(self):
        self._create()
        config = {"sha256": 2, "argon2": dict(TINY_ARGON2)}
        good = self.creator.verify_usb_integrity(str(self.usb), USB_PASSWORD, config)
        self.assertTrue(good["integrity_ok"], good)
        self._plant("fifo")
        with _deadline():
            with self.assertRaises(USBCreationError) as ctx:
                self.creator.verify_usb_integrity(str(self.usb), USB_PASSWORD, config)
        self.assertIn("salt", str(ctx.exception))

    @unittest.skipUnless(POSIX, "FIFO / symbolic links")
    def test_creation_replaces_what_is_no_regular_file(self):
        for kind in ("fifo", "link", "dangling", "huge"):
            with self.subTest(kind=kind):
                # a drive without a vault: one sealed under the salt that is
                # gone could not be carried over, which stops the creation
                # (gitlab#396, tested in test_residuals_396)
                vault = self.portable / self.creator.DATA_DIR / self.creator.VAULT_FILENAME
                if vault.exists():
                    vault.unlink()
                self._plant(kind)
                with _deadline():
                    result = self._create()
                self.assertTrue(result["success"])
                entry = os.lstat(self.salt)
                self.assertTrue(stat.S_ISREG(entry.st_mode))
                salt = self.salt.read_bytes()
                self.assertEqual(len(salt), self.creator.SALT_LENGTH)
                self.assertNotIn(salt, (b"A" * 32, b"B" * 32))
                self.assertFalse((self.tmp / "nowhere").exists())
                self.assertEqual(
                    self.creator._load_or_create_salt(self.portable, create=False), salt
                )

    @unittest.skipUnless(POSIX, "FIFO / symbolic links")
    def test_a_directory_at_the_salt_name_stops_creation(self):
        self._plant("directory")
        with self.assertRaises(USBCreationError):
            self._create()

    def test_generated_drive_script_compiles_and_reports_a_bad_salt(self):
        """The script is an f-string template: its own braces must survive."""
        self._create()
        script = (self.portable / "crypt.py").read_text(encoding="utf-8")
        compile(script, "crypt.py", "exec")
        self.assertIn('eprint(f"Cannot use this drive\'s salt: {exc}")', script)

    def test_an_existing_regular_salt_is_replaced_on_creation(self):
        """Decided in gitlab#395: a fresh salt, unless a keystore.encrypted sealed
        under the old one stays on the drive (tested in test_residuals_395)."""
        self._create()
        first = self.salt.read_bytes()
        self._create()
        self.assertNotEqual(self.salt.read_bytes(), first)


class TestReparsePointsCountAsLinks(_Drive):
    """Windows junctions are directories to S_ISLNK; lstat marks them as reparse points."""

    REPARSE = 0x400  # stat.FILE_ATTRIBUTE_REPARSE_POINT

    JUNCTION = 0xA0000003  # IO_REPARSE_TAG_MOUNT_POINT (name surrogate)
    SYMLINK = 0xA000000C  # IO_REPARSE_TAG_SYMLINK
    CLOUD = 0x9000001A  # IO_REPARSE_TAG_CLOUD: a placeholder file, not a link

    def _entry(self, mode, attributes, tag=JUNCTION):
        return types.SimpleNamespace(
            st_mode=mode, st_file_attributes=attributes, st_reparse_tag=tag
        )

    def test_helper(self):
        is_link = usb_creator.USBDriveCreator._is_link_like
        self.assertTrue(is_link(self._entry(stat.S_IFLNK | 0o777, 0)))
        self.assertTrue(is_link(self._entry(stat.S_IFDIR | 0o755, self.REPARSE)))
        self.assertTrue(is_link(self._entry(stat.S_IFREG | 0o644, self.REPARSE | 0x20)))
        self.assertTrue(is_link(self._entry(stat.S_IFDIR | 0o755, self.REPARSE, self.SYMLINK)))
        self.assertFalse(is_link(self._entry(stat.S_IFDIR | 0o755, 0x10)))
        # reparse points that are not links: cloud placeholders, dedup, compression
        self.assertFalse(is_link(self._entry(stat.S_IFREG | 0o644, self.REPARSE, self.CLOUD)))
        self.assertFalse(is_link(self._entry(stat.S_IFREG | 0o644, self.REPARSE, 0x80000013)))
        # a reparse point without a tag to judge by is taken for a link
        untagged = types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0x400)
        self.assertTrue(is_link(untagged))
        self.assertFalse(is_link(types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755)))
        self.assertFalse(is_link(os.lstat(self.usb)))

    def test_a_junction_where_a_directory_belongs_is_refused(self):
        (self.portable / "config").mkdir(parents=True)
        real_lstat = os.lstat

        def fake_lstat(path, *a, **kw):
            entry = real_lstat(path, *a, **kw)
            if Path(path) == self.portable / "config":
                return self._entry(entry.st_mode, self.REPARSE | 0x10)
            return entry

        with mock.patch.object(usb_creator.os, "lstat", side_effect=fake_lstat):
            with self.assertRaises(USBCreationError) as ctx:
                usb_creator.USBDriveCreator._refuse_linked_directory(self.portable / "config")
        self.assertIn("link", str(ctx.exception))
        usb_creator.USBDriveCreator._refuse_linked_directory(self.portable / "config")

    def test_the_integrity_scan_refuses_a_junction(self):
        self._create()
        junction = self.portable / "config" / "extra"
        junction.mkdir()
        real_lstat = os.lstat

        def fake_lstat(path, *a, **kw):
            entry = real_lstat(path, *a, **kw)
            if Path(path) == junction:
                return self._entry(entry.st_mode, self.REPARSE | 0x10)
            return entry

        with mock.patch.object(usb_creator.os, "lstat", side_effect=fake_lstat):
            with self.assertRaises(USBCreationError):
                self._create()

    @unittest.skipUnless(POSIX, "symbolic links")
    def test_real_symlinks_are_still_refused_by_the_scan(self):
        self._create()
        os.symlink(self.tmp, self.portable / "config" / "extra")
        with self.assertRaises(USBCreationError):
            self._create()


class TestVaultExtractionDoesNotFollowLinks(_Drive):
    def setUp(self):
        super().setUp()
        self.key = bytes(range(32))
        self.source = self.tmp / "source"
        (self.source / "sub").mkdir(parents=True)
        (self.source / "a.txt").write_bytes(b"alpha")
        (self.source / "sub" / "b.txt").write_bytes(b"beta")
        self.vault = self.tmp / self.creator.VAULT_FILENAME
        self.assertEqual(self.creator._seal_workspace_vault(self.source, self.vault, self.key), 2)
        self.dest = self.tmp / "dest"
        self.dest.mkdir()

    def test_plain_extraction(self):
        self.assertEqual(self.creator._unlock_workspace_vault(self.vault, self.dest, self.key), 2)
        self.assertEqual((self.dest / "a.txt").read_bytes(), b"alpha")
        self.assertEqual((self.dest / "sub" / "b.txt").read_bytes(), b"beta")
        if POSIX:
            self.assertEqual(stat.S_IMODE(os.lstat(self.dest / "a.txt").st_mode) & 0o077, 0)
        self.assertEqual(sorted(p.name for p in self.dest.iterdir()), ["a.txt", "sub"])

    @unittest.skipUnless(POSIX, "symbolic links")
    def test_a_link_inside_the_destination_is_replaced(self):
        other = self.dest / "other.txt"
        other.write_bytes(b"keep me")
        os.symlink(other, self.dest / "a.txt")
        self.creator._unlock_workspace_vault(self.vault, self.dest, self.key)
        self.assertEqual(other.read_bytes(), b"keep me")
        self.assertFalse((self.dest / "a.txt").is_symlink())
        self.assertEqual((self.dest / "a.txt").read_bytes(), b"alpha")

    @unittest.skipUnless(POSIX, "symbolic links")
    def test_a_link_out_of_the_destination_is_not_written_through(self):
        victim = self.tmp / "victim"
        victim.write_bytes(b"original")
        os.symlink(victim, self.dest / "a.txt")
        try:
            self.creator._unlock_workspace_vault(self.vault, self.dest, self.key)
        except USBCreationError:
            pass  # refusing is as good as replacing the link
        self.assertEqual(victim.read_bytes(), b"original")

    @unittest.skipUnless(POSIX, "symbolic links")
    def test_a_linked_subdirectory_is_refused(self):
        outside = self.tmp / "outside"
        outside.mkdir()
        os.symlink(outside, self.dest / "sub")
        with self.assertRaises(USBCreationError):
            self.creator._unlock_workspace_vault(self.vault, self.dest, self.key)
        self.assertEqual(list(outside.iterdir()), [])

    def _vault_with_member(self, name):
        import io
        import tarfile

        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as tar:
            info = tarfile.TarInfo(name)
            info.size = 4
            tar.addfile(info, io.BytesIO(b"evil"))
        nonce = b"\x01" * self.creator.NONCE_LENGTH
        path = self.tmp / "crafted.vault"
        path.write_bytes(nonce + AESGCM(self.key).encrypt(nonce, buffer.getvalue(), None))
        return path

    def test_member_names_that_leave_the_destination_are_refused(self):
        for name in ("../escaped", "/abs-escaped", "sub/../../escaped", "a/..", ".."):
            with self.subTest(name=name):
                with self.assertRaises(USBCreationError):
                    self.creator._unlock_workspace_vault(
                        self._vault_with_member(name), self.dest, self.key
                    )
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir() if "escaped" in p.name), [])
        self.assertFalse(Path("/abs-escaped").exists())

    def test_nested_member_inside_the_destination(self):
        vault = self._vault_with_member("deep/er/file.txt")
        self.assertEqual(self.creator._unlock_workspace_vault(vault, self.dest, self.key), 1)
        self.assertEqual((self.dest / "deep" / "er" / "file.txt").read_bytes(), b"evil")

    @unittest.skipUnless(POSIX, "file modes")
    def test_sealed_vault_is_owner_only_without_a_chmod_by_path(self):
        with mock.patch.object(usb_creator.os, "chmod") as chmod:
            self.creator._seal_workspace_vault(self.source, self.vault, self.key)
        chmod.assert_not_called()
        self.assertEqual(stat.S_IMODE(os.lstat(self.vault).st_mode) & 0o077, 0)


STAGES = {
    "argon2": dict(TINY_ARGON2),
    "balloon": {"enabled": True, "time_cost": 1, "space_cost": 16, "parallelism": 1},
    "scrypt": {"enabled": True, "n": 64, "r": 1, "p": 1},
    "hkdf": {"enabled": True, "info": "openssl_encrypt_hkdf"},
    "randomx": {"enabled": True, "mode": "light"},
}
NO_COUNT = (0, -1, -10, True, False, 1.0, 2.5, "2", [1])


def _config(name, rounds, absent=False):
    config = {"sha256": 2, "argon2": dict(TINY_ARGON2)}
    stage = dict(STAGES[name])
    if absent:
        stage.pop("rounds", None)
    else:
        stage["rounds"] = rounds
    config[name] = stage
    return config


class TestSequentialStagesMustRunAtLeastOnce(unittest.TestCase):
    def test_gate_refuses_what_is_no_positive_count(self):
        for name in STAGES:
            for rounds in NO_COUNT + (None,):
                with self.subTest(stage=name, rounds=rounds):
                    with self.assertRaises(ValueError) as ctx:
                        crypt_core._reject_zero_pass_kdf_rounds(_config(name, rounds))
                    self.assertIn(f"--{name}-rounds", str(ctx.exception))
                    self.assertIn("gitlab#391", str(ctx.exception))

    def test_gate_accepts_real_counts_and_absence(self):
        for name in STAGES:
            for rounds in (1, 2, 10):
                crypt_core._reject_zero_pass_kdf_rounds(_config(name, rounds))
            crypt_core._reject_zero_pass_kdf_rounds(_config(name, None, absent=True))

    def test_a_disabled_stage_is_not_judged(self):
        for name in STAGES:
            for enabled in (False, 0, None, ""):
                config = {"sha256": 2, name: {"enabled": enabled, "rounds": 0}}
                crypt_core._reject_zero_pass_kdf_rounds(config)
            crypt_core._reject_zero_pass_kdf_rounds({"sha256": 2, name: {"rounds": 0}})

    def test_truthy_enabled_counts_like_the_derivation(self):
        with self.assertRaises(ValueError):
            crypt_core._reject_zero_pass_kdf_rounds({"scrypt": {"enabled": 1, "rounds": 0}})

    def test_enabled_in_one_shape_and_the_count_in_the_other(self):
        """The chain reads `enabled` nested and balloon / scrypt / hkdf rounds flat."""
        for name in STAGES:
            mixed = {
                name: dict(STAGES[name], enabled=False, rounds=0),
                "derivation_config": {"kdf_config": {name: {"enabled": True}}},
            }
            with self.subTest(stage=name):
                with self.assertRaises(ValueError):
                    crypt_core._reject_zero_pass_kdf_rounds(mixed)

    def test_the_nested_shape_is_checked_too(self):
        nested = {
            "sha256": 2,
            "derivation_config": {"kdf_config": {"hkdf": {"enabled": True, "rounds": 0}}},
        }
        with self.assertRaises(ValueError):
            crypt_core._reject_zero_pass_kdf_rounds(nested)

    def test_nothing_of_a_hostile_value_reaches_the_message(self):
        with self.assertRaises(ValueError) as ctx:
            crypt_core._reject_zero_pass_kdf_rounds(_config("hkdf", "0\n\x1b[2J$(id)"))
        self.assertNotIn("\x1b", str(ctx.exception))
        self.assertNotIn("$(id)", str(ctx.exception))

    def test_the_combined_gate_applies_it_on_the_sequential_topology_only(self):
        bad = _config("hkdf", 0)
        for version, mode in ((13, "sequential"), (9, None), (10, None), (7, None)):
            with self.subTest(version=version, mode=mode):
                with self.assertRaises(ValueError):
                    crypt_core._reject_unapplied_kdf_parameters(bad, version, mode)
        # independent path: 0 is a truthful record of "one pass" (W-14a)
        crypt_core._reject_unapplied_kdf_parameters(bad, 14, None)
        crypt_core._reject_unapplied_kdf_parameters(bad, 13, "independent")
        crypt_core._reject_unapplied_kdf_parameters(_config("scrypt", 5), 13, "sequential")


class _Files(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.src = os.path.join(self.tmp, "plain")
        with open(self.src, "wb") as fh:
            fh.write(PLAINTEXT)

    def _out(self, name):
        return os.path.join(self.tmp, name)


class TestSequentialEncryptRefuses(_Files):
    def test_encrypt_file(self):
        for name in ("scrypt", "balloon", "hkdf", "argon2"):
            for rounds in (0, -1):
                with self.subTest(stage=name, rounds=rounds):
                    out = self._out(f"{name}{rounds}.enc")
                    # encrypt_file's error wrapper turns the ValueError into its own type
                    with self.assertRaises(Exception) as ctx:
                        encrypt_file(
                            self.src,
                            out,
                            PASSWORD,
                            hash_config=_config(name, rounds),
                            algorithm=EncryptionAlgorithm.AES_GCM,
                            format_version=13,
                            xor_mode="sequential",
                            quiet=True,
                        )
                    self.assertIn("gitlab#391", str(ctx.exception))
                    self.assertFalse(os.path.exists(out))
                    self.assertEqual(os.listdir(self.tmp), ["plain"])

    def test_backstop_at_the_final_topology_decision(self):
        """Still refused when the pre-artifact gate is taken away."""
        out = self._out("backstop.enc")
        with mock.patch.object(crypt_core, "_reject_unapplied_kdf_parameters"):
            with self.assertRaises(Exception) as ctx:
                encrypt_file(
                    self.src,
                    out,
                    PASSWORD,
                    hash_config=_config("hkdf", 0),
                    algorithm=EncryptionAlgorithm.AES_GCM,
                    format_version=13,
                    xor_mode="sequential",
                    quiet=True,
                )
        self.assertIn("gitlab#391", str(ctx.exception))
        self.assertFalse(os.path.exists(out))

    def test_real_round_counts_still_encrypt(self):
        out = self._out("ok.enc")
        config = _config("scrypt", 2)
        config["hkdf"] = dict(STAGES["hkdf"], rounds=3)
        encrypt_file(
            self.src,
            out,
            PASSWORD,
            hash_config=config,
            algorithm=EncryptionAlgorithm.AES_GCM,
            format_version=13,
            xor_mode="sequential",
            quiet=True,
        )
        decrypt_file(out, out + ".dec", PASSWORD, quiet=True)
        with open(out + ".dec", "rb") as fh:
            self.assertEqual(fh.read(), PLAINTEXT)

    def test_the_independent_path_is_unchanged(self):
        out = self._out("independent.enc")
        encrypt_file(
            self.src,
            out,
            PASSWORD,
            hash_config=_config("hkdf", 0),
            algorithm=EncryptionAlgorithm.AES_GCM,
            quiet=True,
        )
        decrypt_file(out, out + ".dec", PASSWORD, quiet=True)

    def test_asymmetric_encrypt_refuses_before_anything_else(self):
        out = self._out("asym.enc")
        with self.assertRaises(ValueError) as ctx:
            crypt_core.encrypt_file_asymmetric(
                self.src, out, [], None, hash_config=_config("hkdf", 0), quiet=True
            )
        self.assertIn("gitlab#391", str(ctx.exception))
        self.assertFalse(os.path.exists(out))

    def test_decrypt_of_an_existing_zero_round_file_is_unchanged(self):
        """Readers keep the recorded behaviour (FORMAT.md 5.5: zero rounds, snapshot kept)."""
        out = self._out("legacy.enc")
        with mock.patch.object(crypt_core, "_reject_zero_pass_kdf_rounds"):
            encrypt_file(
                self.src,
                out,
                PASSWORD,
                hash_config=_config("hkdf", 0),
                algorithm=EncryptionAlgorithm.AES_GCM,
                format_version=13,
                xor_mode="sequential",
                quiet=True,
            )
        meta = crypt_core.extract_file_metadata(out)["metadata"]
        self.assertEqual(meta["derivation_config"]["kdf_config"]["hkdf"]["rounds"], 0)
        decrypt_file(out, out + ".dec", PASSWORD, quiet=True)
        with open(out + ".dec", "rb") as fh:
            self.assertEqual(fh.read(), PLAINTEXT)


def _run_cli(argv, env):
    out, err = io.StringIO(), io.StringIO()
    old_argv = sys.argv
    sys.argv = ["crypt.py", *argv]
    patched = dict(os.environ)
    patched.pop("PYTEST_CURRENT_TEST", None)
    patched.update(env)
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


class TestCommandLine(_Files):
    ENV = {"OPENSSL_ENCRYPT_PASSWORD": PASSWORD.decode()}
    BASE = (
        "--use-xor-composition",
        # not the default fernet: with an hkdf stage on the sequential chain
        # that combination fails for another reason (gitlab#386)
        "--algorithm",
        "aes-gcm",
        "--enable-scrypt",
        "--scrypt-n",
        "64",
        "--scrypt-r",
        "1",
        "--scrypt-p",
        "1",
        "--scrypt-rounds",
        "1",
        "--enable-hkdf",
    )

    def _encrypt(self, name, *extra):
        out = self._out(name)
        code, _o, err = _run_cli(
            ["encrypt", "-i", self.src, "-o", out, *self.BASE, *extra], self.ENV
        )
        return code, err, out

    def test_control_run_with_real_rounds(self):
        code, err, out = self._encrypt("ok.enc", "--hkdf-rounds", "2")
        self.assertEqual(code, 0, err)
        meta = crypt_core.extract_file_metadata(out)["metadata"]
        self.assertEqual((meta["format_version"], meta.get("xor_mode")), (13, "sequential"))
        self.assertEqual(meta["derivation_config"]["kdf_config"]["hkdf"]["rounds"], 2)

    def test_zero_and_negative_hkdf_rounds_are_refused(self):
        for rounds in ("0", "-3"):
            with self.subTest(rounds=rounds):
                code, err, out = self._encrypt(f"bad{rounds}.enc", "--hkdf-rounds", rounds)
                self.assertNotEqual(code, 0)
                self.assertIn("--hkdf-rounds", err)
                self.assertFalse(os.path.exists(out))


class TestFastPathRekeyLeavesTheSequentialChainAlone(unittest.TestCase):
    """Re-wrapping an envelope key must not make a stage run that nothing has costed."""

    def test_sequential_members_are_untouched(self):
        for name in STAGES:
            for rounds in (0, -4, 7):
                with self.subTest(stage=name, rounds=rounds):
                    derivation = {"kdf_config": {name: dict(STAGES[name], rounds=rounds)}}
                    before = json.dumps(derivation, sort_keys=True)
                    self.assertEqual(
                        crypt_core._normalise_unapplied_kdf_members(derivation, 13, "sequential"),
                        [],
                    )
                    self.assertEqual(json.dumps(derivation, sort_keys=True), before)

    def test_independent_rules_are_unchanged(self):
        derivation = {"kdf_config": {"scrypt": dict(STAGES["scrypt"], rounds=0)}}
        self.assertEqual(crypt_core._normalise_unapplied_kdf_members(derivation, 14, None), [])
        self.assertEqual(derivation["kdf_config"]["scrypt"]["rounds"], 0)


class TestMultiRoundHkdfVector(unittest.TestCase):
    NAME = "v13_seq_hkdf_rounds3"

    def test_vector_is_in_the_manifest_and_is_what_it_says(self):
        with open(SPEC_DIR / "manifest.json") as fh:
            manifest = json.load(fh)
        self.assertIn(self.NAME, manifest["vectors"])
        meta = crypt_core.extract_file_metadata(str(SPEC_DIR / f"{self.NAME}.enc"))["metadata"]
        self.assertEqual(meta["format_version"], 13)
        self.assertEqual(meta.get("xor_mode"), "sequential")
        hkdf = meta["derivation_config"]["kdf_config"]["hkdf"]
        self.assertTrue(hkdf["enabled"])
        self.assertEqual(hkdf["rounds"], 3)

    def test_format_md_has_the_section(self):
        text = (Path(__file__).parents[1] / "docs" / "FORMAT.md").read_text(encoding="utf-8")
        self.assertIn(f"format_spec/{self.NAME}.enc", text)


if __name__ == "__main__":
    unittest.main()
