#!/usr/bin/env python3
"""gitlab#419: identity names, identity files and the atomic identity save."""

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from openssl_encrypt.modules import identity as identity_module
from openssl_encrypt.modules.identity import Identity, validate_identity_name
from openssl_encrypt.modules.key_bundle import _FULL_FINGERPRINT_RE


class TestPatternsEndAtTheEnd(unittest.TestCase):
    """``$`` also matches before a trailing newline; the patterns must not."""

    def test_identity_name_with_a_trailing_newline_is_refused(self):
        validate_identity_name("alice")
        for name in ("alice\n", "alice\n\n", "a\nb"):
            with self.assertRaises(Exception, msg=repr(name)):
                validate_identity_name(name)

    def test_fingerprint_and_algorithm_patterns(self):
        fingerprint = ":".join(["ab"] * 32)
        self.assertTrue(identity_module._IDENTITY_FINGERPRINT_RE.match(fingerprint))
        self.assertFalse(identity_module._IDENTITY_FINGERPRINT_RE.match(fingerprint + "\n"))
        self.assertTrue(identity_module._IDENTITY_ALGORITHM_RE.match("ML-KEM-768"))
        self.assertFalse(identity_module._IDENTITY_ALGORITHM_RE.match("ML-KEM-768\n"))
        self.assertTrue(_FULL_FINGERPRINT_RE.match(fingerprint))
        self.assertFalse(_FULL_FINGERPRINT_RE.match(fingerprint + "\n"))


class TestIdentitySave(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.identity = Identity.generate("alice", None, "first passphrase 419")

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.path = Path(self.tmp) / "alice"

    def _contents(self):
        return {
            name: (self.path / name).read_bytes()
            for name in sorted(os.listdir(self.path))
            if not name.startswith(".")
        }

    def test_public_key_file_is_not_written_through_a_link(self):
        self.identity.save(self.path, "first passphrase 419")
        outside = Path(self.tmp) / "outside"
        outside.write_bytes(b"untouched")
        os.unlink(self.path / "encryption_public.pem")
        os.symlink(outside, self.path / "encryption_public.pem")
        self.identity.save(self.path, "first passphrase 419", overwrite=True)
        self.assertEqual(outside.read_bytes(), b"untouched")
        self.assertFalse(os.path.islink(self.path / "encryption_public.pem"))
        self.assertEqual(
            (self.path / "encryption_public.pem").read_bytes(), self.identity.encryption_public_key
        )

    def test_a_failure_between_the_private_keys_leaves_the_old_identity(self):
        self.identity.save(self.path, "first passphrase 419")
        before = self._contents()
        real = identity_module._encrypt_private_key
        calls = []

        def failing(*args, **kwargs):
            calls.append(kwargs.get("key_purpose", ["encryption", "signing"][len(calls) % 2]))
            if len(calls) == 2:
                raise RuntimeError("token unplugged")
            return real(*args, **kwargs)

        with mock.patch.object(identity_module, "_encrypt_private_key", failing):
            with self.assertRaises(RuntimeError):
                self.identity.save(self.path, "second passphrase 419", overwrite=True)
        self.assertEqual(calls, ["encryption", "signing"])
        self.assertEqual(self._contents(), before)
        self.assertEqual([n for n in os.listdir(self.path) if n.endswith(".tmp")], [])
        loaded = Identity.load(self.path, "first passphrase 419")
        self.assertEqual(loaded.fingerprint, self.identity.fingerprint)

    def _fail_rename(self, number, also_later=False):
        """os.replace that fails at its ``number``-th call (and, optionally, ever after)."""
        real = os.replace
        calls = []

        def replace(src, dst, *args, **kwargs):
            calls.append(os.path.basename(str(dst)))
            if len(calls) == number or (also_later and len(calls) > number):
                raise OSError(28, "No space left on device")
            return real(src, dst, *args, **kwargs)

        return mock.patch.object(os, "replace", replace), calls

    def test_a_failure_at_any_rename_leaves_the_old_identity_loadable(self):
        """The new private keys belong to the new identity.json: a failure between
        the renames must give back ALL previous files, not a mix."""
        for number in (1, 2, 3, 4, 5):
            with self.subTest(failing_rename=number):
                shutil.rmtree(self.path, ignore_errors=True)
                self.identity.save(self.path, "first passphrase 419")
                before = self._contents()
                patcher, calls = self._fail_rename(number)
                with patcher:
                    with self.assertRaises(OSError):
                        self.identity.save(self.path, "second passphrase 419", overwrite=True)
                self.assertEqual(calls[0], "encryption_private.pem")
                self.assertEqual(self._contents(), before)
                self.assertEqual([n for n in os.listdir(self.path) if n.startswith(".")], [])
                loaded = Identity.load(self.path, "first passphrase 419")
                self.assertEqual(loaded.fingerprint, self.identity.fingerprint)
                with self.assertRaises(Exception):
                    Identity.load(self.path, "second passphrase 419")

    def test_when_the_previous_files_cannot_be_put_back_nothing_is_removed(self):
        self.identity.save(self.path, "first passphrase 419")
        patcher, _calls = self._fail_rename(2, also_later=True)
        with patcher:
            with self.assertRaises(OSError) as caught:
                self.identity.save(self.path, "second passphrase 419", overwrite=True)
        self.assertIn("could not be put back", str(caught.exception))
        names = os.listdir(self.path)
        self.assertTrue(any(n.endswith(".bak") for n in names), names)
        self.assertTrue(any(n.endswith(".tmp") for n in names), names)
        identity_module._warned_leftover_directories.clear()

    def test_a_first_save_that_fails_leaves_nothing_half_written(self):
        patcher, _calls = self._fail_rename(3)
        with patcher:
            with self.assertRaises(OSError):
                self.identity.save(self.path, "first passphrase 419")
        self.assertEqual(os.listdir(self.path), [])

    def test_change_of_passphrase_round_trip_and_modes(self):
        self.identity.save(self.path, "first passphrase 419")
        self.identity.save(self.path, "second passphrase 419", overwrite=True)
        loaded = Identity.load(self.path, "second passphrase 419")
        self.assertEqual(loaded.fingerprint, self.identity.fingerprint)
        with self.assertRaises(Exception):
            Identity.load(self.path, "first passphrase 419")
        if os.name == "posix":
            mode = lambda name: os.stat(self.path / name).st_mode & 0o777  # noqa: E731
            self.assertEqual(mode("encryption_private.pem"), 0o600)
            self.assertEqual(mode("signing_private.pem"), 0o600)
            self.assertEqual(mode("identity.json"), 0o600)
            self.assertEqual(mode("encryption_public.pem"), 0o644)
            self.assertEqual(mode("signing_public.pem"), 0o644)


class TestStoredNameWithALineBreak(unittest.TestCase):
    """What release 1.4.9 could store keeps loading on the 1.4 line (with a warning)."""

    @classmethod
    def setUpClass(cls):
        cls.identity = Identity.generate("alice", None, "stored name passphrase 419")

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.store = identity_module.IdentityStore(base_path=Path(self.tmp) / "store")
        identity_module._warned_trailing_line_break.clear()
        # an identity as 1.4.9 would have stored it under the name "alice\n"
        self.path = self.store.base_path / "alice\n"
        self.identity.save(self.path, "stored name passphrase 419")
        document = json.loads((self.path / "identity.json").read_text())
        document["name"] = "alice\n"
        (self.path / "identity.json").write_text(json.dumps(document))

    def _quietly(self, call):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            try:
                return call(), None, err.getvalue()
            except Exception as exc:  # noqa: BLE001 - asserted by the caller
                return None, exc, err.getvalue()

    def test_nothing_new_of_that_kind_can_be_made(self):
        for call in (
            lambda: validate_identity_name("alice\n"),
            lambda: Identity.generate("alice\n", None, "x" * 20),
        ):
            with self.assertRaises(Exception):
                call()
        with self.assertRaises(Exception):
            validate_identity_name("alice\n\n", stored=True)
        with self.assertRaises(Exception):
            validate_identity_name("ali ce\n", stored=True)

    def test_load_and_lookup_of_the_stored_identity(self):
        loaded, error, err = self._quietly(lambda: Identity.load(self.path, None, False))
        found, lookup_error, lookup_err = self._quietly(
            lambda: self.store.get_by_name("alice\n", load_private_keys=False)
        )
        if identity_module.STORED_TRAILING_LINE_BREAK_ACCEPTED:
            self.assertIsNone(error)
            self.assertEqual(loaded.fingerprint, self.identity.fingerprint)
            self.assertIn("ends with a line break", err)
            self.assertNotIn("alice\n'", err)  # shown escaped, not as a line break
            self.assertIsNone(lookup_error)
            self.assertEqual(found.fingerprint, self.identity.fingerprint)
            self.assertTrue(self.store.identity_exists("alice\n"))
            self.assertEqual(self.store.delete_identity("alice\n"), ["own"])
        else:
            self.assertIsNotNone(error)
            self.assertIsNotNone(lookup_error)

    def test_the_other_name_checks_apply_as_in_1_4_9(self):
        """v1.4.9 (read in its identity.py): pattern with "$", then ".." anywhere,
        then the reserved name compared with the WHOLE value. So "a..b\\n" was
        refused there and stays refused; "contacts\\n" is not the reserved name
        "contacts" and was accepted there."""
        for name in ("a..b\n", "..\n", "x..\n"):
            with self.assertRaises(Exception, msg=repr(name)):
                validate_identity_name(name, stored=True)
        for name in ("contacts", "Contacts", "a..b", ".hidden\n"):
            with self.assertRaises(Exception, msg=repr(name)):
                validate_identity_name(name, stored=True)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            if identity_module.STORED_TRAILING_LINE_BREAK_ACCEPTED:
                validate_identity_name("contacts\n", stored=True)  # as 1.4.9
                validate_identity_name("alice\n", stored=True)
            else:
                for name in ("contacts\n", "alice\n"):
                    with self.assertRaises(Exception):
                        validate_identity_name(name, stored=True)

    def test_the_name_without_the_line_break_is_another_identity(self):
        found, error, _err = self._quietly(
            lambda: self.store.get_by_name("alice", load_private_keys=False)
        )
        self.assertIsNone(error)
        self.assertIsNone(found)


class TestLeftoversOfAnInterruptedSave(unittest.TestCase):
    """A backup holds the previous private key under the previous passphrase."""

    @classmethod
    def setUpClass(cls):
        cls.identity = Identity.generate("alice", None, "leftover passphrase 419")

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.path = Path(self.tmp) / "alice"
        self.identity.save(self.path, "leftover passphrase 419")
        identity_module._warned_leftover_directories.clear()

    def _captured(self, call):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            result = call()
        return result, err.getvalue()

    def _plant(self):
        stale = [
            self.path / ".encryption_private.pem.0123456789abcdef.bak",
            self.path / ".identity.json.fedcba9876543210.tmp",
        ]
        for entry in stale:
            entry.write_bytes(b"old key material")
        keep = [
            self.path / ".encryption_private.pem.0123456789ABCDEF.bak",  # not lower-case hex
            self.path / ".encryption_private.pem.0123456789abcde.bak",  # 15 digits
            self.path / ".notes.0123456789abcdef.bak",  # no identity file
            self.path / "encryption_private.pem.0123456789abcdef.bak",  # no leading dot
        ]
        for entry in keep:
            entry.write_bytes(b"somebody else's")
        outside = Path(self.tmp) / "outside"
        outside.write_bytes(b"untouched")
        link = self.path / ".signing_private.pem.00112233445566aa.bak"
        os.symlink(outside, link)
        folder = self.path / ".signing_public.pem.00112233445566bb.tmp"
        folder.mkdir()
        return stale, keep + [link, folder], outside

    def test_only_exact_regular_leftovers_are_listed(self):
        stale, _keep, _outside = self._plant()
        self.assertEqual(
            sorted(identity_module._leftover_identity_entries(self.path)), sorted(stale)
        )

    def test_load_warns_once(self):
        stale, _keep, _outside = self._plant()
        _loaded, err = self._captured(lambda: Identity.load(self.path, None, False))
        self.assertIn("interrupted identity save", err)
        for entry in stale:
            self.assertIn(entry.name, err)
        _loaded, err = self._captured(lambda: Identity.load(self.path, None, False))
        self.assertEqual(err, "")
        for entry in stale:
            self.assertTrue(entry.exists())  # a load removes nothing

    def test_a_clean_directory_gives_no_warning(self):
        _loaded, err = self._captured(lambda: Identity.load(self.path, None, False))
        self.assertEqual(err, "")

    def test_whole_identity_with_stale_backups_is_swept_with_a_note(self):
        """The save a .bak belongs to went through: no .tmp is left, the identity is whole."""
        stale, keep, outside = self._plant()
        stale[1].unlink()  # the .tmp leftover
        _none, err = self._captured(
            lambda: self.identity.save(self.path, "leftover passphrase 419", overwrite=True)
        )
        self.assertIn("removed 1 file(s)", err)
        self.assertFalse(stale[0].exists())
        for entry in keep:
            self.assertTrue(os.path.lexists(entry), entry)
        self.assertEqual(outside.read_bytes(), b"untouched")
        Identity.load(self.path, "leftover passphrase 419")

    def test_tmp_leftovers_alone_are_swept(self):
        stale, _keep, _outside = self._plant()
        stale[0].unlink()  # the .bak leftover
        _none, err = self._captured(
            lambda: self.identity.save(self.path, "leftover passphrase 419", overwrite=True)
        )
        self.assertIn("removed 1 file(s)", err)
        self.assertFalse(stale[1].exists())

    def test_backups_beside_tmp_leftovers_stop_the_save(self):
        """New files beside old ones: the backups are what has to be put back."""
        stale, _keep, _outside = self._plant()
        before = {
            n: (self.path / n).read_bytes()
            for n in os.listdir(self.path)
            if (self.path / n).is_file()
        }
        with self.assertRaises(identity_module.IdentityError) as caught:
            self._captured(
                lambda: self.identity.save(self.path, "another passphrase 419", overwrite=True)
            )
        message = str(caught.exception)
        self.assertIn(stale[0].name, message)
        self.assertIn("rename each", message)
        after = {
            n: (self.path / n).read_bytes()
            for n in os.listdir(self.path)
            if (self.path / n).is_file()
        }
        self.assertEqual(after, before)

    def test_after_a_failed_rollback_the_next_save_keeps_the_backups(self):
        real = os.replace
        calls = []

        def replace(src, dst, *args, **kwargs):
            calls.append(dst)
            if len(calls) >= 2:
                raise OSError(28, "No space left on device")
            return real(src, dst, *args, **kwargs)

        with mock.patch.object(os, "replace", replace):
            with self.assertRaises(OSError):
                self._captured(
                    lambda: self.identity.save(self.path, "second passphrase 419", overwrite=True)
                )
        backups = sorted(n for n in os.listdir(self.path) if n.endswith(".bak"))
        self.assertTrue(backups)
        contents = {n: (self.path / n).read_bytes() for n in backups}
        with self.assertRaises(identity_module.IdentityError) as caught:
            self._captured(
                lambda: self.identity.save(self.path, "third passphrase 419", overwrite=True)
            )
        for name in backups:
            self.assertIn(name, str(caught.exception))
            self.assertEqual((self.path / name).read_bytes(), contents[name])
        # put back as the message says: the previous identity is there again
        for name in backups:
            target = name[1:].rsplit(".", 2)[0]
            real(self.path / name, self.path / target)
        for name in [n for n in os.listdir(self.path) if n.endswith(".tmp")]:
            os.unlink(self.path / name)
        Identity.load(self.path, "leftover passphrase 419")

    def test_a_backup_of_a_missing_file_or_a_broken_identity_stops_the_save(self):
        backup = self.path / ".signing_private.pem.0123456789abcdef.bak"
        backup.write_bytes(b"previous key")
        os.unlink(self.path / "signing_private.pem")
        with self.assertRaises(identity_module.IdentityError):
            self._captured(
                lambda: self.identity.save(self.path, "leftover passphrase 419", overwrite=True)
            )
        self.assertTrue(backup.exists())

        shutil.rmtree(self.path)
        self.identity.save(self.path, "leftover passphrase 419")
        backup = self.path / ".identity.json.0123456789abcdef.bak"
        backup.write_bytes(b"{}")
        (self.path / "encryption_public.pem").write_bytes(b"not the key of this identity")
        with self.assertRaises(identity_module.IdentityError):
            self._captured(
                lambda: self.identity.save(self.path, "leftover passphrase 419", overwrite=True)
            )
        self.assertTrue(backup.exists())

    def test_a_fifo_at_an_identity_file_does_not_block_the_backup_copy(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("no FIFOs here")
        from openssl_encrypt.modules.file_permissions import PermissionLevel, create_secure_file

        fifo = Path(self.tmp) / "fifo"
        os.mkfifo(fifo)
        backup = Path(self.tmp) / "fifo.bak"
        with self.assertRaises(OSError):  # returns at once instead of waiting for a writer
            identity_module._copy_identity_file(
                fifo, backup, PermissionLevel.OWNER_ONLY, create_secure_file
            )
        self.assertFalse(backup.exists())

    def test_rollback_failure_text_shows_the_directory_escaped(self):
        odd = Path(self.tmp) / "odd\x1b[31mdir"
        self.identity.save(odd, "leftover passphrase 419")
        real = os.replace
        calls = []

        def replace(src, dst, *args, **kwargs):
            calls.append(dst)
            if len(calls) >= 2:
                raise OSError(28, "No space left on device")
            return real(src, dst, *args, **kwargs)

        with mock.patch.object(os, "replace", replace):
            with self.assertRaises(OSError) as caught:
                self._captured(lambda: self.identity.save(odd, "second 419 phrase", overwrite=True))
        self.assertIn("could not be put back", str(caught.exception))
        self.assertNotIn("\x1b", str(caught.exception))

    def test_a_backup_that_cannot_be_removed_is_named(self):
        real = os.unlink

        def unlink(path, *args, **kwargs):
            if str(path).endswith(".bak"):
                raise OSError(13, "Permission denied")
            return real(path, *args, **kwargs)

        with mock.patch.object(os, "unlink", unlink):
            _none, err = self._captured(
                lambda: self.identity.save(self.path, "leftover passphrase 419", overwrite=True)
            )
        self.assertIn("could not be removed", err)
        self.assertIn("previous private key", err)
        left = [n for n in os.listdir(self.path) if n.endswith(".bak")]
        self.assertTrue(left)
        for name in left:
            self.assertIn(name, err)

    def test_every_sibling_and_backup_has_a_token_of_its_own(self):
        names = []
        real = os.replace

        def replace(src, dst, *args, **kwargs):
            names.extend(os.listdir(self.path))
            return real(src, dst, *args, **kwargs)

        with mock.patch.object(os, "replace", replace):
            self.identity.save(self.path, "leftover passphrase 419", overwrite=True)
        tokens = [n.split(".")[-2] for n in set(names) if n.endswith((".tmp", ".bak"))]
        self.assertGreaterEqual(len(tokens), 10)
        self.assertEqual(len(tokens), len(set(tokens)))

    def test_backup_by_copy_where_links_are_unavailable(self):
        """The copy opens the source without following a link and needs a regular file."""
        with mock.patch.object(os, "link", side_effect=OSError(1, "Operation not permitted")):
            self.identity.save(self.path, "second leftover passphrase", overwrite=True)
        Identity.load(self.path, "second leftover passphrase")
        self.assertEqual([n for n in os.listdir(self.path) if n.startswith(".")], [])

        from openssl_encrypt.modules.file_permissions import PermissionLevel, create_secure_file

        outside = Path(self.tmp) / "outside"
        outside.write_bytes(b"secret elsewhere")
        link = Path(self.tmp) / "link"
        os.symlink(outside, link)
        backup = Path(self.tmp) / "copy.bak"
        with self.assertRaises(OSError):
            identity_module._copy_identity_file(
                link, backup, PermissionLevel.OWNER_ONLY, create_secure_file
            )
        self.assertFalse(backup.exists())
        with self.assertRaises(OSError):
            identity_module._copy_identity_file(
                Path(self.tmp), backup, PermissionLevel.OWNER_ONLY, create_secure_file
            )

    def test_rollback_failure_names_what_was_left(self):
        real = os.replace
        calls = []

        def replace(src, dst, *args, **kwargs):
            calls.append(dst)
            if len(calls) >= 2:
                raise OSError(28, "No space left on device")
            return real(src, dst, *args, **kwargs)

        with mock.patch.object(os, "replace", replace):
            with self.assertRaises(OSError) as caught:
                self.identity.save(self.path, "second leftover passphrase", overwrite=True)
        message = str(caught.exception)
        self.assertIn("could not be put back", message)
        for name in os.listdir(self.path):
            if name.endswith((".bak", ".tmp")):
                self.assertIn(name, message)


class TestFingerprintLookupReload(unittest.TestCase):
    def test_reload_by_name_must_carry_the_fingerprint(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        store = identity_module.IdentityStore(base_path=Path(tmp) / "store")
        wanted = Identity.generate("alice", None, "fingerprint reload 419")
        other = Identity.generate("alice", None, "fingerprint reload 419")
        store.add_identity(wanted, passphrase="fingerprint reload 419", overwrite=False)
        found = store.get_by_fingerprint(
            wanted.fingerprint, passphrase="fingerprint reload 419", load_private_keys=True
        )
        self.assertEqual(found.fingerprint, wanted.fingerprint)
        with mock.patch.object(Identity, "load", return_value=other):
            with mock.patch.object(store, "list_identities", return_value=[wanted]):
                with self.assertRaises(identity_module.IdentityError):
                    store.get_by_fingerprint(
                        wanted.fingerprint,
                        passphrase="fingerprint reload 419",
                        load_private_keys=True,
                    )


if __name__ == "__main__":
    unittest.main()
