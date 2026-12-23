#!/usr/bin/env python3
"""A rekey does not drop a file's second factor without being told to (gitlab#414).

A file bound to a hardware token (``encryption.hsm_plugin``) or to a remote
pepper (``encryption.pepper_plugin``) could be rekeyed without ``--hsm`` /
``--pepper-name``: the decryption loads the factor the header names on its
own, the re-encryption ran without one, and the result opened with the new
password alone - "Rekey completed successfully". Measured on v1.4.9 and on
both maintenance lines.

The header is read before the old password is used: such a rekey is refused
unless the factor is given again (the new file is bound to it) or the loss is
confirmed with ``--allow-drop-second-factor``. Nothing about decryption
changes.
"""

import argparse
import base64
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from openssl_encrypt.modules import crypt_cli, crypt_core
from openssl_encrypt.modules.crypt_core import (
    EncryptionAlgorithm,
    decrypt_file,
    encrypt_file,
    extract_file_metadata,
    rekey_file,
)
from openssl_encrypt.modules.crypt_errors import RekeyRefusal

OLD = b"Second-Factor-414-old!x"
NEW = b"Second-Factor-414-new?y"
PLAINTEXT = b"gitlab#414\n" * 4
HASH_CONFIG = {"sha256": 1000}


class _Token:
    """Stands in for a challenge-response plugin (two-argument ``get_hsm_pepper``)."""

    plugin_id = "yubikey_hsm"
    name = "stand-in token"

    def __init__(self):
        self.asked = 0

    def initialize(self, config):
        return SimpleNamespace(success=True, message="")

    def get_hsm_pepper(self, salt, context):
        self.asked += 1
        return SimpleNamespace(
            success=True, message="", data={"hsm_pepper": b"\x41" * 20, "slot": 1}
        )


class _PepperServer:
    """Stands in for the remote pepper plugin: keeps the sealed blobs by name."""

    def __init__(self):
        self.blobs = {}
        self.deleted = []
        self.refuse_delete = False

    def store_pepper(self, name, pepper_encrypted, description=""):
        self.blobs[name] = pepper_encrypted

    def get_pepper(self, name):
        return self.blobs[name]

    def update_pepper(self, name, pepper_encrypted, **_):
        self.blobs[name] = pepper_encrypted

    def delete_pepper(self, name):
        if self.refuse_delete:
            raise RuntimeError("server said no")
        del self.blobs[name]
        self.deleted.append(name)


def _header(path):
    with open(path, "rb") as handle:
        return json.loads(base64.b64decode(handle.read().split(b":", 1)[0]))


class _Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="rekey414-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.plain = os.path.join(self.tmp, "plain")
        with open(self.plain, "wb") as handle:
            handle.write(PLAINTEXT)
        self.enc = os.path.join(self.tmp, "file.enc")
        self.token = _Token()
        self.server = _PepperServer()
        # the stand-in token reports no binding fields: keep the core from
        # asking a real challenge-response family member for them
        family = mock.patch.object(crypt_core, "_CR_FAMILY_PLUGIN_IDS", frozenset())
        family.start()
        self.addCleanup(family.stop)

    def _write(self, **factors):
        with contextlib.redirect_stderr(io.StringIO()):
            encrypt_file(
                self.plain,
                self.enc,
                OLD,
                dict(HASH_CONFIG),
                quiet=True,
                algorithm=EncryptionAlgorithm.AES_GCM,
                **factors,
            )
        with open(self.enc, "rb") as handle:
            return handle.read()

    def _token_file(self, **more):
        return self._write(hsm_plugin=self.token, **more)

    def _pepper_file(self):
        return self._write(pepper_plugin=self.server)

    @contextlib.contextmanager
    def _factors_load_on_their_own(self):
        """What a decryption does without --hsm: it loads what the header names."""
        from openssl_encrypt.plugins import pepper as pepper_package

        with mock.patch.object(
            crypt_core, "_auto_load_hsm_plugin", lambda manager, name: self.token
        ), mock.patch.object(
            pepper_package.PepperConfig, "from_file", lambda *a, **k: SimpleNamespace(enabled=True)
        ), mock.patch.object(
            pepper_package, "PepperPlugin", lambda config: self.server
        ):
            yield

    @contextlib.contextmanager
    def _no_factor_available(self):
        from openssl_encrypt.plugins import pepper as pepper_package

        with mock.patch.object(
            crypt_core, "_auto_load_hsm_plugin", mock.Mock(side_effect=RuntimeError("no token"))
        ), mock.patch.object(
            pepper_package.PepperConfig, "from_file", mock.Mock(side_effect=RuntimeError("none"))
        ):
            yield

    def _rekey(self, **kwargs):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            result = rekey_file(
                self.enc, None, OLD, NEW, quiet=False, hash_config=dict(HASH_CONFIG), **kwargs
            )
        return result, err.getvalue()

    def _opens_with(self, password, **kwargs):
        with contextlib.redirect_stderr(io.StringIO()):
            return decrypt_file(self.enc, None, password, quiet=True, **kwargs)


class TestSourceFactors(unittest.TestCase):
    """What the header of a rekey source says about second factors."""

    def test_factors_are_read_from_the_encryption_section(self):
        read = crypt_core._rekey_source_second_factors
        for encryption, expected in (
            ({}, []),
            ({"hsm_plugin": "yubikey_hsm"}, ["hsm"]),
            ({"pepper_plugin": "remote", "pepper_name": "n"}, ["pepper"]),
            ({"hsm_plugin": "piv_hsm", "pepper_plugin": "remote"}, ["hsm", "pepper"]),
            ({"hsm_plugin": "", "pepper_plugin": None}, []),
        ):
            with self.subTest(encryption=encryption):
                self.assertEqual(read({"metadata": {"encryption": encryption}}), expected)

    def test_a_header_without_such_a_section_names_none(self):
        read = crypt_core._rekey_source_second_factors
        for odd in (None, {}, {"metadata": None}, {"metadata": {"encryption": []}}, "x", 7):
            with self.subTest(header=odd):
                self.assertEqual(read(odd), [])

    def test_the_refusal_text(self):
        refusal = crypt_core.rekey_second_factor_refusal
        header = {"metadata": {"encryption": {"hsm_plugin": "yubikey_hsm"}}}
        text = refusal(header, hardware_token=False, pepper=False, allow_drop=False)
        self.assertIn("hardware token", text)
        self.assertIn("yubikey_hsm", text)
        self.assertIn("--hsm", text)
        self.assertIn("--allow-drop-second-factor", text)
        self.assertNotIn("pepper", text.replace("--pepper-name", ""))
        self.assertIsNone(refusal(header, hardware_token=True, pepper=False, allow_drop=False))
        self.assertIsNone(refusal(header, hardware_token=False, pepper=False, allow_drop=True))
        # the other factor does not stand in for the one the file has
        self.assertIsNotNone(refusal(header, hardware_token=False, pepper=True, allow_drop=False))
        both = {"metadata": {"encryption": {"hsm_plugin": "piv_hsm", "pepper_plugin": "remote"}}}
        text = refusal(both, hardware_token=True, pepper=False, allow_drop=False)
        self.assertIn("remote pepper", text)
        self.assertNotIn("hardware token", text)
        self.assertIsNone(refusal(both, hardware_token=True, pepper=True, allow_drop=False))
        self.assertIsNone(
            refusal(
                {"metadata": {"encryption": {}}},
                hardware_token=False,
                pepper=False,
                allow_drop=False,
            )
        )

    def test_a_plugin_name_from_the_header_is_shown_escaped_and_cut(self):
        header = {"metadata": {"encryption": {"hsm_plugin": "evil\x1b[2J" + "x" * 500}}}
        text = crypt_core.rekey_second_factor_refusal(
            header, hardware_token=False, pepper=False, allow_drop=False
        )
        self.assertNotIn("\x1b", text)
        self.assertLess(len(text), 700)


class TestTokenBoundFile(_Case):
    def test_refused_before_the_old_password_is_used(self):
        before = self._token_file()
        asked = self.token.asked
        with self._factors_load_on_their_own(), mock.patch.object(
            crypt_core, "decrypt_file", side_effect=AssertionError("old password used")
        ):
            with self.assertRaises(RekeyRefusal) as ctx:
                self._rekey()
        self.assertIn("--allow-drop-second-factor", str(ctx.exception))
        self.assertIn("hardware token", str(ctx.exception))
        self.assertEqual(self.token.asked, asked, "the token was asked")
        with open(self.enc, "rb") as handle:
            self.assertEqual(handle.read(), before)
        self.assertEqual(sorted(os.listdir(self.tmp)), ["file.enc", "plain"])

    def test_given_again_the_new_file_is_bound_to_it(self):
        self._token_file()
        result, _ = self._rekey(hsm_plugin=self.token)
        self.assertTrue(result)
        self.assertEqual(_header(self.enc)["encryption"].get("hsm_plugin"), "yubikey_hsm")
        with self._no_factor_available():
            with self.assertRaises(Exception):
                self._opens_with(NEW)
        self.assertEqual(self._opens_with(NEW, hsm_plugin=self.token), PLAINTEXT)
        with self.assertRaises(Exception):
            self._opens_with(OLD, hsm_plugin=self.token)

    def test_dropped_only_when_that_is_confirmed(self):
        self._token_file()
        with self._factors_load_on_their_own():
            result, err = self._rekey(allow_drop_second_factor=True)
        self.assertTrue(result)
        self.assertIn("hardware token", err)
        self.assertIn("not bound", err)
        self.assertNotIn("hsm_plugin", _header(self.enc)["encryption"])
        with self._no_factor_available():
            self.assertEqual(self._opens_with(NEW), PLAINTEXT)

    def test_the_note_about_the_drop_is_not_said_under_quiet(self):
        self._token_file()
        err = io.StringIO()
        with self._factors_load_on_their_own(), contextlib.redirect_stderr(err):
            rekey_file(
                self.enc,
                None,
                OLD,
                NEW,
                quiet=True,
                hash_config=dict(HASH_CONFIG),
                allow_drop_second_factor=True,
            )
        self.assertNotIn("not bound", err.getvalue())

    def test_a_pepper_does_not_stand_in_for_the_token(self):
        self._token_file()
        with mock.patch.object(
            crypt_core, "decrypt_file", side_effect=AssertionError("old password used")
        ):
            with self.assertRaises(RekeyRefusal):
                self._rekey(pepper_plugin=self.server, pepper_name="some-name")


class TestPepperBoundFile(_Case):
    def test_refused_before_the_old_password_is_used(self):
        before = self._pepper_file()
        self.assertEqual(_header(self.enc)["encryption"].get("pepper_plugin"), "remote")
        with self._factors_load_on_their_own(), mock.patch.object(
            crypt_core, "decrypt_file", side_effect=AssertionError("old password used")
        ):
            with self.assertRaises(RekeyRefusal) as ctx:
                self._rekey()
        self.assertIn("remote pepper", str(ctx.exception))
        self.assertIn("--pepper-name", str(ctx.exception))
        with open(self.enc, "rb") as handle:
            self.assertEqual(handle.read(), before)

    def test_dropped_only_when_that_is_confirmed(self):
        self._pepper_file()
        with self._factors_load_on_their_own():
            result, err = self._rekey(allow_drop_second_factor=True)
        self.assertTrue(result)
        self.assertIn("remote pepper", err)
        self.assertNotIn("pepper_plugin", _header(self.enc)["encryption"])
        with self._no_factor_available():
            self.assertEqual(self._opens_with(NEW), PLAINTEXT)

    def test_with_a_new_pepper_the_new_file_is_bound_to_it(self):
        self._pepper_file()
        old_name = _header(self.enc)["encryption"]["pepper_name"]
        with self._factors_load_on_their_own():  # the decryption fetches the old one
            result, _ = self._rekey(pepper_plugin=self.server)
        self.assertTrue(result)
        encryption = _header(self.enc)["encryption"]
        self.assertEqual(encryption.get("pepper_plugin"), "remote")
        new_name = encryption["pepper_name"]
        self.assertNotEqual(new_name, old_name, "the pepper sealed under the old password")
        self.assertIn(new_name, self.server.blobs)
        self.assertIn(old_name, self.server.blobs, "the old pepper must not be replaced")
        with self._no_factor_available():
            with self.assertRaises(Exception):
                self._opens_with(NEW)
        with self._factors_load_on_their_own():
            self.assertEqual(self._opens_with(NEW), PLAINTEXT)
            with self.assertRaises(Exception):
                self._opens_with(OLD)

    def test_a_name_without_a_plugin_binds_nothing_and_is_refused(self):
        before = self._pepper_file()
        name = _header(self.enc)["encryption"]["pepper_name"]
        for given in (name, "another-name"):
            with self.subTest(name=given), self._factors_load_on_their_own():
                with mock.patch.object(
                    crypt_core, "decrypt_file", side_effect=AssertionError("old password used")
                ):
                    with self.assertRaises(RekeyRefusal) as ctx:
                        self._rekey(pepper_name=given)
                self.assertIn("without a pepper plugin", str(ctx.exception))
        with open(self.enc, "rb") as handle:
            self.assertEqual(handle.read(), before)

    def test_the_files_own_pepper_cannot_be_taken_over_by_name(self):
        before = self._pepper_file()
        name = _header(self.enc)["encryption"]["pepper_name"]
        with mock.patch.object(
            crypt_core, "decrypt_file", side_effect=AssertionError("old password used")
        ):
            with self.assertRaises(RekeyRefusal) as ctx:
                self._rekey(pepper_plugin=self.server, pepper_name=name)
        self.assertIn("sealed under the old password", str(ctx.exception))
        self.assertIn("--pepper", str(ctx.exception))
        with open(self.enc, "rb") as handle:
            self.assertEqual(handle.read(), before)


class TestPepperOfAFailedRekey(_Case):
    """A pepper this run stored for a file that was never installed is deleted
    again - that one, never the pepper the source uses."""

    def _fail_after_the_write(self):
        return mock.patch.object(crypt_core, "_rekey_factors_missing_in", return_value=["pepper"])

    def test_the_new_pepper_is_deleted_and_the_old_one_stays(self):
        before = self._pepper_file()
        old_name = _header(self.enc)["encryption"]["pepper_name"]
        with self._factors_load_on_their_own(), self._fail_after_the_write():
            with self.assertRaises(RekeyRefusal):
                self._rekey(pepper_plugin=self.server)
        self.assertEqual(list(self.server.blobs), [old_name])
        self.assertEqual(len(self.server.deleted), 1)
        self.assertNotEqual(self.server.deleted[0], old_name)
        with open(self.enc, "rb") as handle:
            self.assertEqual(handle.read(), before)

    def test_a_failed_delete_names_the_pepper(self):
        self._pepper_file()
        old_name = _header(self.enc)["encryption"]["pepper_name"]
        self.server.refuse_delete = True
        err = io.StringIO()
        with self._factors_load_on_their_own(), self._fail_after_the_write():
            with contextlib.redirect_stderr(err), self.assertRaises(RekeyRefusal):
                rekey_file(
                    self.enc,
                    None,
                    OLD,
                    NEW,
                    quiet=True,
                    hash_config=dict(HASH_CONFIG),
                    pepper_plugin=self.server,
                )
        left = [name for name in self.server.blobs if name != old_name]
        self.assertEqual(len(left), 1)
        self.assertIn(left[0], err.getvalue())
        self.assertIn("could not be deleted", err.getvalue())
        self.assertNotIn(old_name, err.getvalue())

    def test_a_failure_before_anything_was_stored_deletes_nothing(self):
        self._pepper_file()
        with self._factors_load_on_their_own(), mock.patch.object(
            crypt_core, "encrypt_file", side_effect=RuntimeError("before the pepper")
        ):
            with self.assertRaises(Exception):
                self._rekey(pepper_plugin=self.server)
        self.assertEqual(self.server.deleted, [])

    def test_only_stored_names_are_recorded(self):
        recorder = crypt_core._CreatedPepperRecorder(self.server)
        self.assertTrue(recorder)
        recorder.store_pepper(name="new-one", pepper_encrypted=b"x", description="")
        recorder.update_pepper("old-one", b"y")
        self.assertEqual(recorder.get_pepper("old-one"), b"y")
        self.assertEqual(recorder.created, ["new-one"])
        failing = mock.MagicMock()
        failing.store_pepper.side_effect = RuntimeError("no")
        recorder = crypt_core._CreatedPepperRecorder(failing)
        with self.assertRaises(RuntimeError):
            recorder.store_pepper(name="never", pepper_encrypted=b"x")
        self.assertEqual(recorder.created, [])


class TestPepperOfAnInstalledRekey(_Case):
    """Once the new bytes are in the user's file, the pepper they need stays -
    whatever fails afterwards (gitlab#414, closing review)."""

    def _new_name(self, old_name):
        names = [name for name in self.server.blobs if name != old_name]
        self.assertEqual(len(names), 1, self.server.blobs.keys())
        return names[0]

    def _assert_installed(self, old_name):
        new_name = self._new_name(old_name)
        self.assertEqual(self.server.deleted, [], "the pepper of the installed file was deleted")
        self.assertEqual(_header(self.enc)["encryption"]["pepper_name"], new_name)
        with self._factors_load_on_their_own():
            self.assertEqual(self._opens_with(NEW), PLAINTEXT)

    def _linked(self):
        other = os.path.join(self.tmp, "other-name.enc")
        try:
            os.link(self.enc, other)  # a second name: the rekey writes through
        except (OSError, NotImplementedError, AttributeError):
            self.skipTest("no hard links here")

    def test_a_mode_change_that_fails_after_the_write_through(self):
        self._pepper_file()
        old_name = _header(self.enc)["encryption"]["pepper_name"]
        self._linked()
        with self._factors_load_on_their_own(), mock.patch.object(
            crypt_core, "set_secure_permissions", side_effect=PermissionError("not the owner")
        ):
            result, err = self._rekey(pepper_plugin=self.server)
        self.assertTrue(result, "a rekey that was written is not a failed one")
        self.assertIn("permissions could not be set", err)
        self._assert_installed(old_name)

    def test_an_interrupt_right_after_the_rename(self):
        self._pepper_file()
        old_name = _header(self.enc)["encryption"]["pepper_name"]
        with self._factors_load_on_their_own(), mock.patch.object(
            crypt_core, "_fsync_directory", side_effect=KeyboardInterrupt
        ):
            with self.assertRaises(KeyboardInterrupt):
                self._rekey(pepper_plugin=self.server)
        self._assert_installed(old_name)

    def test_the_file_itself_is_asked_when_the_flag_was_never_set(self):
        # an interrupt in the instant between the rename and the flag: the
        # file names the new pepper, so the pepper is not deleted
        self._pepper_file()
        old_name = _header(self.enc)["encryption"]["pepper_name"]
        real_replace = os.replace

        def replace_then_interrupt(source, target):
            real_replace(source, target)
            raise KeyboardInterrupt

        with self._factors_load_on_their_own(), mock.patch.object(
            crypt_core.os, "replace", side_effect=replace_then_interrupt
        ):
            with self.assertRaises(KeyboardInterrupt):
                self._rekey(pepper_plugin=self.server)
        self._assert_installed(old_name)

    def test_an_interrupt_during_the_write_through_after_the_bytes_are_in(self):
        self._pepper_file()
        old_name = _header(self.enc)["encryption"]["pepper_name"]
        self._linked()
        with self._factors_load_on_their_own(), mock.patch.object(
            crypt_core, "set_secure_permissions", side_effect=KeyboardInterrupt
        ):
            with self.assertRaises(KeyboardInterrupt):
                self._rekey(pepper_plugin=self.server)
        self._assert_installed(old_name)

    def test_a_failure_before_the_rename_still_deletes_the_new_pepper(self):
        before = self._pepper_file()
        old_name = _header(self.enc)["encryption"]["pepper_name"]
        with self._factors_load_on_their_own(), mock.patch.object(
            crypt_core.os, "replace", side_effect=OSError("no space")
        ):
            with self.assertRaises(Exception):
                self._rekey(pepper_plugin=self.server)
        self.assertEqual(list(self.server.blobs), [old_name])
        self.assertEqual(len(self.server.deleted), 1)
        with open(self.enc, "rb") as handle:
            self.assertEqual(handle.read(), before)

    def test_a_failed_write_through_that_was_restored_deletes_it_too(self):
        before = self._pepper_file()
        old_name = _header(self.enc)["encryption"]["pepper_name"]
        self._linked()
        with self._factors_load_on_their_own(), mock.patch.object(
            crypt_core.os, "fsync", side_effect=OSError("i/o error")
        ):
            with self.assertRaises(Exception):
                self._rekey(pepper_plugin=self.server)
        self.assertEqual(list(self.server.blobs), [old_name])
        with open(self.enc, "rb") as handle:
            self.assertEqual(handle.read(), before)

    def test_the_writer_names_what_happened(self):
        self._write()
        with open(self.enc, "rb") as handle:
            new = handle.read() + b"x"
        self._linked()
        with mock.patch.object(
            crypt_core, "set_secure_permissions", side_effect=PermissionError("not the owner")
        ):
            with self.assertRaises(crypt_core.ReplacementWrittenError) as ctx:
                crypt_core._write_replacement_bytes(new, self.enc, None)
        self.assertIsInstance(ctx.exception, OSError)
        self.assertIsInstance(ctx.exception.__cause__, PermissionError)
        with open(self.enc, "rb") as handle:
            self.assertEqual(handle.read(), new, "the bytes are in place")


class TestThePreviousPepperIsNamed(_Case):
    def test_a_note_and_a_json_warning_after_a_rekey_onto_a_new_pepper(self):
        from openssl_encrypt.modules import json_output

        self._pepper_file()
        old_name = _header(self.enc)["encryption"]["pepper_name"]
        json_output.reset_emitted()
        outcome = {}
        with self._factors_load_on_their_own():
            result, err = self._rekey(pepper_plugin=self.server, outcome=outcome)
        self.assertTrue(result)
        self.assertIn(old_name, err)
        self.assertIn("still on the pepper server", err)
        self.assertTrue(any(old_name in text for text in json_output.pending_warnings()))
        self.assertEqual(outcome["previous_pepper"], old_name)
        self.assertEqual(
            outcome["created_peppers"], [_header(self.enc)["encryption"]["pepper_name"]]
        )
        self.assertIn(old_name, self.server.blobs, "nothing is deleted automatically")
        self.assertEqual(self.server.deleted, [])

    def test_quiet_keeps_it_off_stderr_but_in_the_document(self):
        from openssl_encrypt.modules import json_output

        self._pepper_file()
        old_name = _header(self.enc)["encryption"]["pepper_name"]
        json_output.reset_emitted()
        err = io.StringIO()
        with self._factors_load_on_their_own(), contextlib.redirect_stderr(err):
            rekey_file(
                self.enc,
                None,
                OLD,
                NEW,
                quiet=True,
                hash_config=dict(HASH_CONFIG),
                pepper_plugin=self.server,
            )
        self.assertNotIn(old_name, err.getvalue())
        self.assertTrue(any(old_name in text for text in json_output.pending_warnings()))

    def test_a_caller_that_installs_the_result_gets_it_handed(self):
        self._pepper_file()
        old_name = _header(self.enc)["encryption"]["pepper_name"]
        outcome = {}
        with self._factors_load_on_their_own():
            result, err = self._rekey(
                pepper_plugin=self.server, outcome=outcome, announce_completion=False
            )
        self.assertNotIn("still on the pepper server", err)
        self.assertEqual(outcome["previous_pepper"], old_name)
        self.assertEqual(len(outcome["created_peppers"]), 1)

    def test_no_note_without_a_previous_pepper(self):
        self._write()
        outcome = {}
        result, err = self._rekey(outcome=outcome)
        self.assertNotIn("pepper", err)
        self.assertEqual(outcome, {"created_peppers": [], "previous_pepper": None})


class TestArmoredSourceWithAPepper(_Case):
    """The command line installs the re-armored result itself."""

    FAST = ["--algorithm", "aes-gcm", "--enable-argon2", "--argon2-rounds", "1"]
    ENV = {"CRYPT_PASSWORD": OLD.decode(), "OPENSSL_ENCRYPT_REKEY_PASSWORD": NEW.decode()}

    def _armored_pepper_file(self):
        from openssl_encrypt.modules.armor import armor_file

        self._pepper_file()
        name = _header(self.enc)["encryption"]["pepper_name"]
        armor_file(self.enc)
        return name

    def test_a_failed_write_back_deletes_the_new_pepper(self):
        old_name = self._armored_pepper_file()
        with open(self.enc, "rb") as handle:
            before = handle.read()
        with self._factors_load_on_their_own(), mock.patch.object(
            crypt_core, "_write_replacement_bytes", side_effect=OSError("disk full")
        ):
            code, out, err = _run_cli(["rekey", "-i", self.enc, "--pepper", *self.FAST], self.ENV)
        self.assertEqual(code, 1, err)
        self.assertEqual(list(self.server.blobs), [old_name])
        self.assertEqual(len(self.server.deleted), 1)
        with open(self.enc, "rb") as handle:
            self.assertEqual(handle.read(), before)

    def test_a_mode_change_that_fails_after_the_write_back(self):
        from openssl_encrypt.modules.armor import dearmor_file

        old_name = self._armored_pepper_file()
        other = os.path.join(self.tmp, "other-name.asc")
        try:
            os.link(self.enc, other)  # a second name: written through
        except (OSError, NotImplementedError, AttributeError):
            self.skipTest("no hard links here")
        with self._factors_load_on_their_own(), mock.patch.object(
            crypt_core, "set_secure_permissions", side_effect=PermissionError("not the owner")
        ):
            code, out, err = _run_cli(
                ["rekey", "-i", self.enc, "--pepper", *self.FAST, "--json"], self.ENV
            )
        self.assertEqual(code, 0, err)
        self.assertNotIn("still opens with the old password", err)
        self.assertIn("now opens with the new password", err)
        document = json.loads(out.strip().splitlines()[-1])
        self.assertEqual(document["status"], "ok")
        self.assertTrue(any("new password" in text for text in document.get("warnings", [])))
        self.assertEqual(self.server.deleted, [], "the pepper of the installed file was deleted")
        self.assertEqual(len(self.server.blobs), 2)
        probe = os.path.join(self.tmp, "probe.enc")
        with open(probe, "wb") as handle:
            handle.write(dearmor_file(self.enc))
        new_name = _header(probe)["encryption"]["pepper_name"]
        self.assertNotEqual(new_name, old_name)
        self.assertIn(new_name, self.server.blobs)
        with self._factors_load_on_their_own(), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(decrypt_file(probe, None, NEW, quiet=True), PLAINTEXT)

    def test_an_error_after_the_bytes_reached_the_file_is_no_failure_either(self):
        old_name = self._armored_pepper_file()
        real = crypt_core._write_replacement_bytes

        def write_then_fail(payload, input_file, output_file):
            real(payload, input_file, output_file)
            raise OSError("reported after the write")

        with self._factors_load_on_their_own(), mock.patch.object(
            crypt_core, "_write_replacement_bytes", side_effect=write_then_fail
        ):
            code, out, err = _run_cli(["rekey", "-i", self.enc, "--pepper", *self.FAST], self.ENV)
        self.assertEqual(code, 0, err)
        self.assertNotIn("still opens with the old password", err)
        self.assertEqual(self.server.deleted, [])

    def test_the_note_comes_after_the_file_was_installed(self):
        old_name = self._armored_pepper_file()
        with self._factors_load_on_their_own():
            code, out, err = _run_cli(
                ["rekey", "-i", self.enc, "--pepper", *self.FAST, "--json"], self.ENV
            )
        self.assertEqual(code, 0, err)
        self.assertIn(old_name, err)
        self.assertLess(err.index("still on the pepper server"), err.index("Rekey completed"))
        document = json.loads(out.strip().splitlines()[-1])
        self.assertTrue(any(old_name in text for text in document.get("warnings", [])), out)
        self.assertEqual(len(self.server.blobs), 2)
        self.assertEqual(self.server.deleted, [])


class TestSmallThings(_Case):
    def test_a_stored_plugin_value_that_is_no_string_matches_nothing(self):
        compatible = crypt_core._hsm_plugins_compatible
        for stored in (["yubikey_hsm"], {"a": 1}, None, 7, True):
            with self.subTest(stored=stored):
                self.assertFalse(compatible("yubikey_hsm", stored))
        self.assertFalse(compatible(None, "yubikey_hsm"))
        self.assertTrue(compatible("onlykey_hsm", "yubikey_hsm"))
        header = {"metadata": {"encryption": {"hsm_plugin": ["yubikey_hsm"]}}}
        text = crypt_core.rekey_second_factor_refusal(
            header,
            hardware_token=True,
            pepper=False,
            allow_drop=False,
            token_plugin_id="yubikey_hsm",
        )
        self.assertIn("cannot open it", text)

    def test_passwords_are_compared_whatever_their_type(self):
        same = crypt_core._same_secret
        self.assertTrue(same(b"abc", bytearray(b"abc")))
        self.assertTrue(same("abc", b"abc"))
        self.assertTrue(same("abc", "abc"))
        self.assertFalse(same(b"abc", b"abd"))
        self.assertFalse(same(None, b"abc"))
        self.assertFalse(same(b"abc", 7))

    def test_the_own_pepper_by_name_is_refused_for_text_passwords_too(self):
        self._pepper_file()
        name = _header(self.enc)["encryption"]["pepper_name"]
        with mock.patch.object(
            crypt_core, "decrypt_file", side_effect=AssertionError("old password used")
        ), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(RekeyRefusal):
                rekey_file(
                    self.enc,
                    None,
                    OLD.decode(),
                    bytearray(NEW),
                    quiet=True,
                    hash_config=dict(HASH_CONFIG),
                    pepper_plugin=self.server,
                    pepper_name=name,
                )

    def test_the_copy_for_the_check_is_put_beside_the_file(self):
        self._token_file()
        other = os.path.join(self.tmp, "other-name.enc")
        try:
            os.link(self.enc, other)  # written through: the result is in memory
        except (OSError, NotImplementedError, AttributeError):
            self.skipTest("no hard links here")
        real = crypt_core.tempfile.mkstemp
        probes = []

        def spy(*args, **kwargs):
            if kwargs.get("prefix") == ".rekey_check_":
                probes.append(kwargs.get("dir"))
            return real(*args, **kwargs)

        with mock.patch.object(crypt_core.tempfile, "mkstemp", side_effect=spy):
            result, _ = self._rekey(hsm_plugin=self.token)
        self.assertTrue(result)
        self.assertEqual(probes, [os.path.dirname(os.path.realpath(self.enc))])
        self.assertEqual(sorted(os.listdir(self.tmp)), ["file.enc", "other-name.enc", "plain"])


class TestWhatWasWrittenIsChecked(_Case):
    """The result is installed only if it records the factors it was to keep."""

    def _writer_that_forgets_the_token(self):
        real = crypt_core.encrypt_file

        def forgetful(**kwargs):
            kwargs["hsm_plugin"] = None
            return real(**kwargs)

        return mock.patch.object(crypt_core, "encrypt_file", side_effect=forgetful)

    def test_in_place(self):
        before = self._token_file()
        with self._writer_that_forgets_the_token():
            with self.assertRaises(RekeyRefusal) as ctx:
                self._rekey(hsm_plugin=self.token)
        self.assertIn("not bound to the hardware token", str(ctx.exception))
        with open(self.enc, "rb") as handle:
            self.assertEqual(handle.read(), before)
        self.assertEqual(sorted(os.listdir(self.tmp)), ["file.enc", "plain"])

    def test_through_a_second_name(self):
        before = self._token_file()
        other = os.path.join(self.tmp, "other-name.enc")
        try:
            os.link(self.enc, other)
        except (OSError, NotImplementedError, AttributeError):
            self.skipTest("no hard links here")
        with self._writer_that_forgets_the_token():
            with self.assertRaises(RekeyRefusal):
                self._rekey(hsm_plugin=self.token)
        for path in (self.enc, other):
            with open(path, "rb") as handle:
                self.assertEqual(handle.read(), before)
        self.assertEqual(sorted(os.listdir(self.tmp)), ["file.enc", "other-name.enc", "plain"])

    def test_a_separate_output_is_removed_again(self):
        before = self._token_file()
        out = os.path.join(self.tmp, "new.enc")
        err = io.StringIO()
        with self._writer_that_forgets_the_token(), contextlib.redirect_stderr(err):
            with self.assertRaises(RekeyRefusal):
                rekey_file(
                    self.enc,
                    out,
                    OLD,
                    NEW,
                    quiet=True,
                    hash_config=dict(HASH_CONFIG),
                    hsm_plugin=self.token,
                )
        self.assertFalse(os.path.exists(out), "a file without the token was left behind")
        with open(self.enc, "rb") as handle:
            self.assertEqual(handle.read(), before)

    def test_the_reader_of_the_result(self):
        missing = crypt_core._rekey_factors_missing_in
        self._token_file()
        self.assertEqual(missing(self.enc, ["hsm"]), [])
        self.assertEqual(missing(self.enc, ["hsm", "pepper"]), ["pepper"])
        with open(self.enc, "rb") as handle:
            data = handle.read()
        self.assertEqual(missing(data, ["hsm"]), [])
        # a header that cannot be read is no answer about the factors
        for unreadable in (b"no header at all", os.path.join(self.tmp, "missing")):
            with self.assertRaises(crypt_core._RekeyResultUnreadable):
                missing(unreadable, ["hsm"])
        with self.assertRaises(crypt_core._RekeyResultUnreadable):
            missing(data, ["hsm"], probe_dir=os.path.join(self.tmp, "no-such-directory"))
        self.assertEqual(missing(b"anything", []), [])
        self.assertEqual(sorted(os.listdir(self.tmp)), ["file.enc", "plain"])

    def test_a_result_that_cannot_be_read_back_is_not_called_unbound(self):
        before = self._token_file()
        with mock.patch.object(
            crypt_core.tempfile, "mkstemp", side_effect=PermissionError("read-only directory")
        ), mock.patch.object(crypt_core, "_rewrites_same_file", return_value=False):
            # written through: the result is in memory and needs a copy to be read
            with self.assertRaises(RekeyRefusal) as ctx:
                self._rekey(hsm_plugin=self.token)
        self.assertIn("could not be checked", str(ctx.exception))
        self.assertNotIn("is not bound", str(ctx.exception))
        with open(self.enc, "rb") as handle:
            self.assertEqual(handle.read(), before)


class TestAnotherKindOfToken(_Case):
    def test_the_refusal_names_both_plugins(self):
        refusal = crypt_core.rekey_second_factor_refusal
        header = {"metadata": {"encryption": {"hsm_plugin": "yubikey_hsm"}}}
        for allow in (False, True):
            text = refusal(
                header,
                hardware_token=True,
                pepper=False,
                allow_drop=allow,
                token_plugin_id="fido2_hsm",
            )
            self.assertIn("yubikey_hsm", text)
            self.assertIn("fido2_hsm", text)
        # the challenge-response family opens each other's files
        self.assertIsNone(
            refusal(
                header,
                hardware_token=True,
                pepper=False,
                allow_drop=False,
                token_plugin_id="onlykey_hsm",
            )
        )
        self.assertIsNone(
            refusal(
                header,
                hardware_token=True,
                pepper=False,
                allow_drop=False,
                token_plugin_id="yubikey_hsm",
            )
        )

    def test_refused_before_the_token_is_asked(self):
        self._token_file()
        other = _Token()
        other.plugin_id = "fido2_hsm"
        with mock.patch.object(
            crypt_core, "decrypt_file", side_effect=AssertionError("old password used")
        ):
            with self.assertRaises(RekeyRefusal) as ctx:
                self._rekey(hsm_plugin=other)
        self.assertIn("fido2_hsm", str(ctx.exception))
        self.assertEqual(other.asked, 0)


class TestHiddenHeaderIsKept(_Case):
    """A keyless hidden header is a property of the file a rekey keeps."""

    def _hidden(self):
        return self._write(hidden_header=True)

    def test_in_place(self):
        self._hidden()
        self.assertTrue(extract_file_metadata(self.enc)["hidden"])
        result, _ = self._rekey()
        self.assertTrue(result)
        described = extract_file_metadata(self.enc)
        self.assertTrue(described["hidden"], "the rekeyed file has a readable header")
        self.assertFalse(described["keyed"])
        with open(self.enc, "rb") as handle:
            self.assertFalse(handle.read().startswith(b"eyJ"))
        self.assertEqual(self._opens_with(NEW), PLAINTEXT)

    def test_with_another_output(self):
        self._hidden()
        out = os.path.join(self.tmp, "new.enc")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertTrue(
                rekey_file(self.enc, out, OLD, NEW, quiet=True, hash_config=dict(HASH_CONFIG))
            )
        self.assertTrue(extract_file_metadata(out)["hidden"])

    def test_a_plain_header_stays_plain(self):
        self._write()
        self._rekey()
        self.assertFalse(extract_file_metadata(self.enc)["hidden"])

    def test_with_a_token_the_hidden_result_is_checked_too(self):
        self._token_file(hidden_header=True)
        result, _ = self._rekey(hsm_plugin=self.token)
        self.assertTrue(result)
        described = extract_file_metadata(self.enc)
        self.assertTrue(described["hidden"])
        self.assertEqual(described["metadata"]["encryption"].get("hsm_plugin"), "yubikey_hsm")


class TestOtherFiles(_Case):
    def test_a_file_without_a_second_factor_is_rekeyed_as_before(self):
        self._write()
        result, err = self._rekey()
        self.assertTrue(result)
        self.assertNotIn("second factor", err)
        self.assertEqual(self._opens_with(NEW), PLAINTEXT)

    def test_the_confirmation_changes_nothing_for_such_a_file(self):
        self._write()
        result, err = self._rekey(allow_drop_second_factor=True)
        self.assertTrue(result)
        self.assertNotIn("not bound", err)


class TestEnvelopeSource(_Case):
    """The header-only path of an envelope file derives without the factor."""

    def _envelope_token_file(self):
        return self._token_file(envelope=True)

    def test_refused_with_the_reason_instead_of_a_failed_unwrap(self):
        before = self._envelope_token_file()
        self.assertTrue(_header(self.enc)["encryption"].get("wrapped_dek"))
        with mock.patch.object(
            crypt_core, "_rekey_envelope_fast", side_effect=AssertionError("header-only path")
        ):
            err = io.StringIO()
            with contextlib.redirect_stderr(err), self.assertRaises(RekeyRefusal) as ctx:
                rekey_file(self.enc, None, OLD, NEW, quiet=True)
        self.assertIn("--allow-drop-second-factor", str(ctx.exception))
        with open(self.enc, "rb") as handle:
            self.assertEqual(handle.read(), before)

    def test_a_confirmed_drop_never_takes_the_header_only_path(self):
        self._envelope_token_file()
        with self._factors_load_on_their_own(), mock.patch.object(
            crypt_core, "_rekey_envelope_fast", side_effect=AssertionError("header-only path")
        ):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                result = rekey_file(
                    self.enc, None, OLD, NEW, quiet=True, allow_drop_second_factor=True
                )
        self.assertTrue(result)
        self.assertNotIn("hsm_plugin", _header(self.enc)["encryption"])
        with self._no_factor_available():
            self.assertEqual(self._opens_with(NEW), PLAINTEXT)


def _run_cli(argv, env=None):
    out, err = io.StringIO(), io.StringIO()
    old_argv = sys.argv
    sys.argv = ["crypt.py", *argv]
    patched = dict(os.environ)
    patched.pop("PYTEST_CURRENT_TEST", None)
    patched.pop("CRYPT_PASSWORD", None)
    patched.update(env or {})
    try:
        from openssl_encrypt.modules.json_output import reset_emitted

        reset_emitted()
        with mock.patch.dict(os.environ, patched, clear=True):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    returned = crypt_cli.main()
                    code = returned if isinstance(returned, int) else 0
                except SystemExit as exc:
                    code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    finally:
        sys.argv = old_argv
    return code, out.getvalue(), err.getvalue()


class TestCommandLine(_Case):
    ENV = {
        "CRYPT_PASSWORD": OLD.decode(),
        "OPENSSL_ENCRYPT_REKEY_PASSWORD": NEW.decode(),
    }

    def test_refused_before_any_password_with_one_error_document(self):
        before = self._token_file()
        with mock.patch.object(crypt_core, "rekey_file", return_value=True) as rekey, mock.patch(
            "getpass.getpass", side_effect=AssertionError("prompted")
        ), mock.patch.object(
            crypt_cli, "_claim_explicit_output", side_effect=AssertionError("output reserved")
        ):
            code, out, err = _run_cli(["rekey", "-i", self.enc, "--json"], {})
        self.assertEqual(code, 1, err)
        rekey.assert_not_called()
        documents = [json.loads(line) for line in out.splitlines() if line.strip()]
        self.assertEqual(len(documents), 1, out)
        self.assertEqual(documents[0]["status"], "error")
        self.assertIn("--allow-drop-second-factor", json.dumps(documents[0]))
        with open(self.enc, "rb") as handle:
            self.assertEqual(handle.read(), before)
        self.assertEqual(sorted(os.listdir(self.tmp)), ["file.enc", "plain"])

    def test_refused_on_stderr_without_json(self):
        self._pepper_file()
        with mock.patch.object(crypt_core, "rekey_file", return_value=True) as rekey:
            code, out, err = _run_cli(["rekey", "-i", self.enc, "--quiet"], {})
        self.assertEqual(code, 1)
        rekey.assert_not_called()
        self.assertIn("remote pepper", err)
        self.assertIn("--allow-drop-second-factor", err)

    def test_an_armored_source_is_read_as_well(self):
        from openssl_encrypt.modules.armor import armor_file

        self._token_file()
        armor_file(self.enc)
        with mock.patch.object(crypt_core, "rekey_file", return_value=True) as rekey:
            code, out, err = _run_cli(["rekey", "-i", self.enc], {})
        self.assertEqual(code, 1, err)
        rekey.assert_not_called()
        self.assertIn("hardware token", err)
        self.assertEqual(sorted(os.listdir(self.tmp)), ["file.enc", "plain"])

    def test_the_confirmation_reaches_rekey_file(self):
        self._token_file()
        with mock.patch.object(crypt_core, "rekey_file", return_value=True) as rekey:
            code, out, err = _run_cli(
                ["rekey", "-i", self.enc, "--allow-drop-second-factor"], self.ENV
            )
        self.assertEqual(code, 0, err)
        self.assertTrue(rekey.call_args.kwargs.get("allow_drop_second_factor"))

    def test_without_it_rekey_file_is_told_so(self):
        self._write()
        with mock.patch.object(crypt_core, "rekey_file", return_value=True) as rekey:
            code, out, err = _run_cli(["rekey", "-i", self.enc], self.ENV)
        self.assertEqual(code, 0, err)
        self.assertFalse(rekey.call_args.kwargs.get("allow_drop_second_factor"))

    def test_the_options_that_give_a_factor_again(self):
        self._token_file()
        refusal = crypt_cli._rekey_second_factor_refusal

        def args(**given):
            values = dict(
                input=self.enc,
                hsm=None,
                pepper=False,
                pepper_name=None,
                allow_drop_second_factor=False,
            )
            values.update(given)
            return argparse.Namespace(**values)

        self.assertIsNotNone(refusal(args()))
        self.assertIsNone(refusal(args(hsm="yubikey")))
        self.assertIsNone(refusal(args(hsm="onlykey")))
        # another kind of token cannot open the file: said before it is initialised
        self.assertIn("fido2_hsm", refusal(args(hsm="fido2")))
        self.assertIn("piv_hsm", refusal(args(hsm="PIV", allow_drop_second_factor=True)))
        self.assertIsNone(refusal(args(allow_drop_second_factor=True)))
        self.assertNotIn("put the command first", refusal(args()))
        self.assertIsNotNone(refusal(args(pepper_name="n")))
        self._pepper_file()
        self.assertIsNotNone(refusal(args()))
        self.assertIsNone(refusal(args(pepper_name="n")))
        self.assertIsNone(refusal(args(pepper=True)))
        self.assertIsNotNone(refusal(args(hsm="yubikey")))

    def test_the_option_first_form_is_told_where_the_options_are(self):
        self._token_file()
        legacy = argparse.Namespace(input=self.enc, hsm=None)  # no pepper / confirmation there
        text = crypt_cli._rekey_second_factor_refusal(legacy)
        self.assertIn("--allow-drop-second-factor", text)
        self.assertIn("put the command first", text)

    def test_a_source_that_cannot_be_read_is_left_to_rekey_file(self):
        refusal = crypt_cli._rekey_second_factor_refusal
        for path in (None, 7, os.path.join(self.tmp, "missing"), self.tmp, self.plain):
            with self.subTest(path=path):
                self.assertIsNone(
                    refusal(
                        argparse.Namespace(input=path, hsm=None, pepper=False, pepper_name=None)
                    )
                )

    def test_the_option_is_offered_by_the_rekey_command(self):
        code, out, err = _run_cli(["rekey", "--help"])
        self.assertIn("--allow-drop-second-factor", out + err)


class TestReadingIsUntouched(_Case):
    def test_decryption_loads_the_factor_the_header_names_as_before(self):
        self._token_file()
        with self._factors_load_on_their_own():
            self.assertEqual(self._opens_with(OLD), PLAINTEXT)
        self.assertEqual(extract_file_metadata(self.enc)["algorithm"], "aes-gcm")


if __name__ == "__main__":
    unittest.main()
