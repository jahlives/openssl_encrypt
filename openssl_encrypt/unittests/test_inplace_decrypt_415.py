#!/usr/bin/env python3
"""gitlab#415: decrypting in place (``--overwrite``).

Closing review of the 1.4.10 pre-release work: the plaintext of a
password-based in-place decryption got the full mode of the ciphertext, an
armored recipient-mode file was truncated in place, and a namespace used for
a second run carried the per-run state of the first.
"""

import contextlib
import getpass
import io
import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from openssl_encrypt.modules import crypt_cli

PASSWORD = "Correct-Horse-Battery-Staple-9!x"
PASSPHRASE = "identity-pass-415"
KDF = ("--algorithm", "aes-gcm", "--enable-argon2", "--argon2-rounds", "1")
POSIX = os.name == "posix"


def _legacy_format_option():
    """``--legacy-format`` where the line writes the hidden header by default.

    The recipient-mode reader of the command line recognises the plain
    header only; these tests are about what happens to the files, not about
    that.
    """
    import inspect

    from openssl_encrypt.modules import crypt_cli_subparser

    return (
        ("--legacy-format",)
        if '"--legacy-format"' in inspect.getsource(crypt_cli_subparser)
        else ()
    )


LEGACY_FORMAT = _legacy_format_option()


def _run(argv, password=PASSWORD, prompt=None, namespace=None):
    """Run the command line in this process; returns (status, stderr)."""
    err = io.StringIO()
    code = 0
    patches = [
        mock.patch.object(sys, "argv", ["openssl-encrypt", *argv]),
        mock.patch.dict(os.environ, {"CRYPT_PASSWORD": password} if password else {}),
        contextlib.redirect_stderr(err),
        contextlib.redirect_stdout(io.StringIO()),
    ]
    if prompt is not None:
        patches.append(mock.patch.object(getpass, "getpass", return_value=prompt))
    with contextlib.ExitStack() as stack:
        for patch in patches:
            stack.enter_context(patch)
        try:
            if namespace is not None:
                code = crypt_cli.main_with_args(namespace) or 0
            else:
                code = crypt_cli.main() or 0
        except SystemExit as leaving:
            code = leaving.code if isinstance(leaving.code, int) else (1 if leaving.code else 0)
    return code, err.getvalue()


def _liboqs() -> bool:
    try:
        from openssl_encrypt.modules.pqc_signing import LIBOQS_AVAILABLE

        return bool(LIBOQS_AVAILABLE)
    except Exception:
        return False


class _Files(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.plain = os.path.join(self.tmp, "plain.txt")
        with open(self.plain, "w", encoding="utf-8") as handle:
            handle.write("gitlab#415\n")

    def _encrypted(self, name="data.enc", *extra):
        enc = os.path.join(self.tmp, name)
        code, err = _run(["encrypt", "-i", self.plain, "-o", enc, *KDF, "--quiet", *extra])
        self.assertEqual(code, 0, err[-800:])
        return enc

    def _text(self, path):
        with open(path, "rb") as handle:
            return handle.read()


@unittest.skipUnless(POSIX, "POSIX modes")
class TestModeOfThePlaintext(_Files):
    def test_password_based_in_place_keeps_only_the_owner_bits(self):
        for before, after in ((0o644, 0o600), (0o755, 0o700), (0o600, 0o600), (0o440, 0o400)):
            with self.subTest(before=oct(before)):
                enc = self._encrypted("m%o.enc" % before)
                os.chmod(enc, before)
                code, err = _run(["decrypt", "-i", enc, "--overwrite", "--quiet"])
                self.assertEqual(code, 0, err[-800:])
                self.assertEqual(self._text(enc), b"gitlab#415\n")
                self.assertEqual(stat.S_IMODE(os.stat(enc).st_mode), after)

    def test_in_place_encryption_keeps_the_mode_of_the_file(self):
        """Ciphertext, not plaintext: unchanged behaviour."""
        target = os.path.join(self.tmp, "shared.txt")
        shutil.copyfile(self.plain, target)
        os.chmod(target, 0o644)
        code, err = _run(["encrypt", "-i", target, "--overwrite", *KDF, "--quiet"])
        self.assertEqual(code, 0, err[-800:])
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o644)


@unittest.skipUnless(POSIX and _liboqs(), "POSIX with liboqs")
class _Recipient(_Files):
    """A recipient-mode file and the identities to open it."""

    @classmethod
    def setUpClass(cls):
        from openssl_encrypt.modules.identity import Identity, IdentityStore

        cls.base = tempfile.mkdtemp()
        cls.store = os.path.join(cls.base, "store")
        store = IdentityStore(base_path=Path(cls.store))
        for name in ("alice415", "bob415"):
            store.add_identity(Identity.generate(name, None, PASSPHRASE), PASSPHRASE)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.base, ignore_errors=True)

    def setUp(self):
        super().setUp()
        patch = mock.patch.dict(os.environ, {"OPENSSL_ENCRYPT_IDENTITY_STORE": self.store})
        patch.start()
        self.addCleanup(patch.stop)

    def _for_alice(self, name, *extra):
        enc = os.path.join(self.tmp, name)
        code, err = _run(
            [
                "encrypt",
                "-i",
                self.plain,
                "-o",
                enc,
                "--for-identity",
                "alice415",
                "--sign-with",
                "bob415",
                "--quiet",
                *LEGACY_FORMAT,
                *extra,
            ],
            password=None,
            prompt=PASSPHRASE,
        )
        self.assertEqual(code, 0, err[-800:])
        return enc

    def _open_in_place(self, enc, *extra, prompt=PASSPHRASE):
        return _run(
            ["decrypt", "-i", enc, "--with-key", "alice415", "--no-verify", "--overwrite", *extra],
            password=None,
            prompt=prompt,
        )


class TestModeOfTheRecipientPlaintext(_Recipient):
    def test_recipient_mode_in_place_is_owner_only(self):
        enc = self._for_alice("msg.enc")
        os.chmod(enc, 0o644)
        code, err = self._open_in_place(enc, "--quiet")
        self.assertEqual(code, 0, err[-800:])
        self.assertEqual(self._text(enc), b"gitlab#415\n")
        self.assertEqual(stat.S_IMODE(os.stat(enc).st_mode) & 0o077, 0)


class TestArmoredRecipientFileInPlace(_Recipient):
    """``decrypt -i msg.asc --with-key … --overwrite``: the input the core
    sees is the de-armored temporary copy, so it took the user's file for a
    distinct output and truncated the only ciphertext before rewriting it."""

    def test_the_plaintext_replaces_the_armored_file(self):
        asc = self._for_alice("msg.asc", "--armor")
        os.chmod(asc, 0o644)
        code, err = self._open_in_place(asc, "--quiet")
        self.assertEqual(code, 0, err[-800:])
        self.assertEqual(self._text(asc), b"gitlab#415\n")
        self.assertEqual(stat.S_IMODE(os.stat(asc).st_mode) & 0o077, 0)
        self.assertEqual(sorted(os.listdir(self.tmp)), ["msg.asc", "plain.txt"])

    def test_a_failure_in_the_middle_of_the_write_leaves_the_armored_file(self):
        from openssl_encrypt.modules import crypt_core

        asc = self._for_alice("msg.asc", "--armor")
        before = self._text(asc)
        real = crypt_core._open_distinct_output
        written_to = []

        def failing(path, *args, **kwargs):
            handle = real(path, *args, **kwargs)
            written_to.append(os.path.basename(str(path)))

            def partial(data):
                handle.write(data[: max(1, len(data) // 2)])
                handle.flush()
                raise OSError(28, "No space left on device")

            wrapper = mock.MagicMock(wraps=handle)
            wrapper.write = partial
            wrapper.__enter__.return_value = wrapper
            wrapper.__exit__.side_effect = lambda *exc: handle.close()
            return wrapper

        with mock.patch.object(crypt_core, "_open_distinct_output", failing):
            code, _err = self._open_in_place(asc, "--quiet")
        self.assertNotEqual(code, 0)
        self.assertTrue(written_to, "the failure was not injected")
        self.assertNotIn("msg.asc", written_to)  # never the user's file itself
        self.assertEqual(self._text(asc), before)
        # ... and the part of the plaintext that was written is gone
        self.assertEqual(sorted(os.listdir(self.tmp)), ["msg.asc", "plain.txt"])

    def test_a_wrong_passphrase_leaves_the_armored_file(self):
        asc = self._for_alice("msg.asc", "--armor")
        before = self._text(asc)
        code, _err = self._open_in_place(asc, "--quiet", prompt="not-the-passphrase")
        self.assertNotEqual(code, 0)
        self.assertEqual(self._text(asc), before)
        self.assertEqual(sorted(os.listdir(self.tmp)), ["msg.asc", "plain.txt"])

    def test_a_link_given_as_the_input_is_replaced_not_written_through(self):
        asc = self._for_alice("real.asc", "--armor")
        link = os.path.join(self.tmp, "link.asc")
        os.symlink(asc, link)
        before = self._text(asc)
        code, err = self._open_in_place(link, "--quiet")
        self.assertEqual(code, 0, err[-800:])
        self.assertEqual(self._text(asc), before)  # the target keeps the ciphertext
        self.assertFalse(os.path.islink(link))
        self.assertEqual(self._text(link), b"gitlab#415\n")

    def _in_a_directory_that_takes_no_new_file(self):
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("root creates files anywhere")
        folder = os.path.join(self.tmp, "readonly")
        os.mkdir(folder)
        asc = self._for_alice(os.path.join("readonly", "msg.enc.asc"), "--armor")
        os.chmod(folder, 0o555)
        self.addCleanup(os.chmod, folder, 0o755)
        return folder, asc

    def test_a_directory_that_takes_no_sibling(self):
        """A file of the user in a directory they cannot create files in.
        The 1.4 line writes it through as release 1.4.9 ran there (with a
        warning that --quiet does not silence); 1.5 refuses and says why."""
        folder, asc = self._in_a_directory_that_takes_no_new_file()
        before = self._text(asc)
        code, err = self._open_in_place(asc, "--quiet")
        if hasattr(crypt_cli, "_DIRECTORY_NOT_WRITABLE"):
            self.assertEqual(code, 0, err[-800:])
            self.assertIn("rewritten in place because its directory is not writable", err)
            self.assertEqual(self._text(asc), b"gitlab#415\n")
            self.assertEqual(stat.S_IMODE(os.stat(asc).st_mode) & 0o077, 0)
        else:
            self.assertEqual(code, 1)
            self.assertIn("could not be created beside the input", err)
            self.assertIn("not rewritten in place", err)
            self.assertEqual(self._text(asc), before)
        self.assertEqual(os.listdir(folder), ["msg.enc.asc"])

    def test_a_wrong_passphrase_there_leaves_the_file(self):
        folder, asc = self._in_a_directory_that_takes_no_new_file()
        before = self._text(asc)
        code, _err = self._open_in_place(asc, "--quiet", prompt="not-the-passphrase")
        self.assertNotEqual(code, 0)
        self.assertEqual(self._text(asc), before)

    # -- the fallback write itself fails (1.4 line) ------------------------

    def _fallback_run(self, failing=None, **patches):
        """Decrypt in place where no sibling can be created; returns
        (code, stderr, de-armored copies the run made, the armored bytes)."""
        if not hasattr(crypt_cli, "_settle_fallback_ciphertext_copy"):
            self.skipTest("1.5 refuses instead of writing through")
        from openssl_encrypt.modules import crypt_core

        folder, asc = self._in_a_directory_that_takes_no_new_file()
        before = self._text(asc)
        private = os.path.join(self.tmp, "tmpdir")
        os.mkdir(private)
        stack = [mock.patch.object(tempfile, "tempdir", private)]
        if failing is not None:
            stack.append(mock.patch.object(crypt_core, "_open_distinct_output", failing))
        for name, value in patches.items():
            stack.append(mock.patch.object(crypt_core, name, value))
        with contextlib.ExitStack() as entered:
            for patch in stack:
                entered.enter_context(patch)
            code, err = self._open_in_place(asc, "--quiet")
        copies = [os.path.join(private, n) for n in os.listdir(private) if n.endswith(".dearmored")]
        return code, err, copies, asc, before

    def _failing_writer(self):
        from openssl_encrypt.modules import crypt_core

        real = crypt_core._open_distinct_output

        def failing(path, *args, **kwargs):
            handle = real(path, *args, **kwargs)

            def partial(data):
                handle.write(data[: max(1, len(data) // 2)])
                handle.flush()
                raise OSError(5, "Input/output error")

            wrapper = mock.MagicMock(wraps=handle)
            wrapper.write = partial
            wrapper.__enter__.return_value = wrapper
            wrapper.__exit__.side_effect = lambda *exc: handle.close()
            return wrapper

        return failing

    def test_a_failed_write_through_keeps_the_complete_ciphertext_and_names_it(self):
        code, err, copies, asc, before = self._fallback_run(self._failing_writer())
        self.assertEqual(code, 1, err[-800:])
        self.assertNotEqual(self._text(asc), before, "the failure was not injected")
        # the copy outlives the run's own cleanup, owner-only, and is named
        self.assertEqual(len(copies), 1, copies)
        crypt_cli_cleanup = [c for c in copies if os.path.exists(c)]
        self.assertEqual(crypt_cli_cleanup, copies)
        self.assertEqual(stat.S_IMODE(os.stat(copies[0]).st_mode), 0o600)
        self.assertIn(copies[0], err)
        self.assertIn("INCOMPLETE", err)
        self.assertIn("check it before you rely", err)
        # the temporary area does not last: the user is told to move the copy
        self.assertIn("move it somewhere permanent NOW", err)
        self.assertIn(f"openssl-encrypt decrypt -i {copies[0]} --with-key NAME -o NEWFILE", err)
        # ... and it is a ciphertext that opens
        out = os.path.join(self.tmp, "recovered.txt")
        code, err = _run(
            ["decrypt", "-i", copies[0], "--with-key", "alice415", "--no-verify", "-o", out, "-q"],
            password=None,
            prompt=PASSPHRASE,
        )
        self.assertEqual(code, 0, err[-800:])
        self.assertEqual(self._text(out), b"gitlab#415\n")

    def test_a_completed_write_through_removes_the_copy(self):
        code, err, copies, asc, _before = self._fallback_run()
        self.assertEqual(code, 0, err[-800:])
        self.assertEqual(self._text(asc), b"gitlab#415\n")
        self.assertEqual(copies, [])
        self.assertNotIn("INCOMPLETE", err)

    def test_a_failure_before_the_first_byte_removes_the_copy(self):
        """The user's file is still the armored one: nothing to keep a copy for."""

        def refuses(payload, input_file, output_file):
            raise OSError(5, "Input/output error")

        code, err, copies, asc, before = self._fallback_run(_write_replacement_bytes=refuses)
        self.assertEqual(code, 1, err[-800:])
        self.assertEqual(self._text(asc), before)
        self.assertEqual(copies, [])
        self.assertNotIn("INCOMPLETE", err)

    def test_only_the_mode_change_failing_is_a_success_with_a_warning(self):
        from openssl_encrypt.modules import crypt_core

        real = crypt_core._write_replacement_bytes

        def written_then_mode_fails(payload, input_file, output_file):
            real(payload, input_file, output_file)
            raise crypt_core.ReplacementWrittenError("the file was written, but ...")

        code, err, copies, asc, _before = self._fallback_run(
            _write_replacement_bytes=written_then_mode_fails
        )
        self.assertEqual(code, 0, err[-800:])
        self.assertIn("its permissions could not be set", err)
        self.assertEqual(self._text(asc), b"gitlab#415\n")
        self.assertEqual(copies, [])
        self.assertNotIn("INCOMPLETE", err)

    # -- review of the fallback ------------------------------------------------

    def _state(self, content=b"part of the plaint", copy=True):
        if not hasattr(crypt_cli, "_FallbackWrite"):
            self.skipTest("1.5 refuses instead of writing through")
        import argparse

        target = os.path.join(self.tmp, "half-written")
        with open(target, "wb") as handle:
            handle.write(content)
        kept = os.path.join(self.tmp, "kept.dearmored")
        if copy:
            with open(kept, "wb") as handle:
                handle.write(b"ciphertext")
            os.chmod(kept, 0o644)
        args = argparse.Namespace(_armored_input_sha256=b"\x00" * 32, json=False)
        return args, crypt_cli._FallbackWrite(target, kept), kept

    def _said(self, call):
        with mock.patch.object(crypt_cli, "eprint") as said:
            call()
        return " ".join(str(c.args[0]) for c in said.call_args_list)

    def test_a_copy_that_is_gone_is_said_to_be_gone(self):
        args, state, _kept = self._state(copy=False)
        text = self._said(lambda: crypt_cli._settle_fallback_ciphertext_copy(args, state))
        self.assertIn("could not be kept", text)
        # never "restore over it" without saying that the file may be complete
        self.assertIn("if the file is not the complete plaintext", text)

    def test_the_plaintext_is_synced_before_the_copy_is_removed(self):
        args, state, kept = self._state(content=b"the complete plaintext")
        order = []
        real_remove = os.remove

        def durable(target):
            order.append(("sync", os.path.exists(kept), state.completed))
            return True

        def remove(path):
            order.append(("remove", state.completed))
            return real_remove(path)

        with mock.patch.object(
            crypt_cli, "_make_in_place_plaintext_durable", durable
        ), mock.patch.object(crypt_cli.os, "remove", remove):
            text = self._said(lambda: crypt_cli._complete_fallback_write(args, state))
        self.assertEqual(order, [("sync", True, False), ("remove", True)])
        self.assertEqual(text, "")
        self.assertFalse(os.path.exists(kept))

    def test_the_sync_really_syncs_the_file(self):
        args, state, _kept = self._state()
        synced = []
        real = os.fsync
        with mock.patch.object(crypt_cli.os, "fsync", lambda fd: (synced.append(fd), real(fd))[1]):
            self.assertTrue(crypt_cli._make_in_place_plaintext_durable(state.target))
        self.assertGreaterEqual(len(synced), 1)
        with mock.patch.object(crypt_cli.os, "fsync", side_effect=OSError(5, "I/O error")):
            self.assertFalse(crypt_cli._make_in_place_plaintext_durable(state.target))

    def test_a_failed_sync_keeps_the_copy_and_the_run_still_succeeds(self):
        with mock.patch.object(crypt_cli, "_make_in_place_plaintext_durable", return_value=False):
            code, err, copies, asc, _before = self._fallback_run()
        self.assertEqual(code, 0, err[-800:])
        self.assertEqual(self._text(asc), b"gitlab#415\n")
        self.assertEqual(len(copies), 1)
        self.assertIn("could not be made durable", err)
        self.assertIn(copies[0], err)
        self.assertNotIn("INCOMPLETE", err)

    def test_a_signal_after_completion_says_nothing_about_an_incomplete_file(self):
        args, state, kept = self._state(content=b"the complete plaintext")
        state.completed = True
        text = self._said(
            lambda: crypt_cli._settle_fallback_ciphertext_copy(args, state, interrupted=True)
        )
        self.assertEqual(text, "")
        self.assertFalse(os.path.exists(kept))

    def test_it_is_settled_and_said_once(self):
        args, state, kept = self._state()
        first = self._said(
            lambda: crypt_cli._settle_fallback_ciphertext_copy(args, state, interrupted=True)
        )
        again = self._said(lambda: crypt_cli._settle_fallback_ciphertext_copy(args, state))
        after = self._said(lambda: crypt_cli._complete_fallback_write(args, state))
        self.assertIn("interrupted", first)
        self.assertIn("may be INCOMPLETE", first)
        self.assertIn("complete: check it", first)  # it may also be whole
        self.assertNotIn("estore", first)
        self.assertEqual((again, after), ("", ""))
        self.assertTrue(os.path.exists(kept))
        self.assertEqual(stat.S_IMODE(os.stat(kept).st_mode), 0o600)

    def test_the_suggested_command_line_can_be_pasted(self):
        if not hasattr(crypt_cli, "_kept_copy_text"):
            self.skipTest("1.5 refuses instead of writing through")
        text = crypt_cli._kept_copy_text("/tmp/my dir/it's.dearmored")
        self.assertIn(
            """openssl-encrypt decrypt -i '/tmp/my dir/it'"'"'s.dearmored' --with-key""", text
        )
        odd = crypt_cli._kept_copy_text("/tmp/odd\x1b[31m.dearmored")
        self.assertNotIn("\x1b", odd)
        self.assertIn("unusual characters", odd)
        self.assertIn("decrypt -i THAT-FILE", odd)
        for each in (text, odd):
            self.assertIn("move it somewhere permanent NOW", each)

    def test_the_notes_travel_in_the_json_document(self):
        if not hasattr(crypt_cli, "_fallback_note"):
            self.skipTest("1.5 refuses instead of writing through")
        import argparse

        from openssl_encrypt.modules import json_output

        json_output.reset_emitted()
        self.addCleanup(json_output.reset_emitted)
        with mock.patch.object(crypt_cli, "eprint"):
            crypt_cli._fallback_note(
                argparse.Namespace(json=True), "kept at:\n  /tmp/x.dearmored", error=True
            )
        self.assertIn("kept at: /tmp/x.dearmored", json_output.pending_warnings())

    def test_a_failing_message_never_sends_the_run_down_another_route(self):
        """stderr closed (BrokenPipe) while the failure is reported: the outer
        handler takes any Exception for "not a recipient file" and would go
        on with the password route."""
        from openssl_encrypt.modules import crypt_core

        with mock.patch.object(
            crypt_cli, "_settle_fallback_ciphertext_copy", side_effect=BrokenPipeError
        ), mock.patch.object(
            crypt_cli, "_report_asymmetric_decrypt_failure", side_effect=BrokenPipeError
        ), mock.patch.object(
            crypt_cli, "decrypt_file"
        ) as password_route:
            code, _err, _copies, _asc, _before = self._fallback_run(self._failing_writer())
        self.assertEqual(code, 1)
        password_route.assert_not_called()
        self.assertTrue(hasattr(crypt_core, "decrypt_file"))

    def test_an_interrupt_after_the_write_leaves_no_plaintext_copy(self):
        """Ctrl-C between the write and the rename: the complete staged
        plaintext is overwritten and removed, not left and not just unlinked."""
        asc = self._for_alice("msg.asc", "--armor")
        before = self._text(asc)
        shredded = []
        real = crypt_cli.secure_shred_file

        def spy(path, *args, **kwargs):
            shredded.append(os.path.basename(str(path)))
            return real(path, *args, **kwargs)

        with mock.patch.object(
            crypt_cli, "_install_in_place_plaintext", side_effect=KeyboardInterrupt
        ), mock.patch.object(crypt_cli, "secure_shred_file", spy):
            try:
                code, _err = self._open_in_place(asc, "--quiet")
            except KeyboardInterrupt:
                code = 130
        self.assertNotEqual(code, 0)
        self.assertEqual(self._text(asc), before)
        self.assertEqual(sorted(os.listdir(self.tmp)), ["msg.asc", "plain.txt"])
        self.assertTrue(any(name.startswith(".msg.asc.") for name in shredded), shredded)

    def test_a_binary_recipient_file_in_place_still_works(self):
        enc = self._for_alice("msg.enc")
        code, err = self._open_in_place(enc, "--quiet")
        self.assertEqual(code, 0, err[-800:])
        self.assertEqual(self._text(enc), b"gitlab#415\n")


class TestANamespaceUsedForASecondRun(_Files):
    """In-process callers hand ``main_with_args`` a namespace more than once.
    What a run notes on it for itself must not reach the next run."""

    def _namespace(self, argv):
        from openssl_encrypt.modules.crypt_cli_subparser import create_subparser_main

        with mock.patch.object(sys, "argv", ["openssl-encrypt", *argv]):
            _parser, namespace = create_subparser_main()
        return namespace

    def _second(self, text, name):
        plain = os.path.join(self.tmp, name + ".txt")
        with open(plain, "w", encoding="utf-8") as handle:
            handle.write(text)
        enc = os.path.join(self.tmp, name + ".enc")
        code, err = _run(["encrypt", "-i", plain, "-o", enc, *KDF, "--quiet"])
        self.assertEqual(code, 0, err[-800:])
        return enc

    def test_the_second_run_touches_only_its_own_file(self):
        armored = self._encrypted("first.asc", "--armor")
        other = self._second("the second file\n", "second")
        namespace = self._namespace(["--quiet", "decrypt", "-i", armored, "--overwrite"])
        code, err = _run([], namespace=namespace)
        self.assertEqual(code, 0, err[-800:])
        self.assertEqual(self._text(armored), b"gitlab#415\n")
        # the same namespace again, for another (not armored) file
        namespace.input = other
        code, err = _run([], namespace=namespace)
        self.assertEqual(code, 0, err[-800:])
        self.assertEqual(self._text(other), b"the second file\n")
        self.assertEqual(self._text(armored), b"gitlab#415\n", "run 2 wrote over the file of run 1")

    def test_nothing_a_run_noted_for_itself_is_left_on_the_namespace(self):
        names = crypt_cli._PER_RUN_ATTRIBUTES
        for expected in (
            "_original_input",
            "_armored_input_sha256",
            "_keyring_store_pending",
            "_password_from_env",
            "_rekey_committed",
            "_random_password_file_written",
        ):
            self.assertIn(expected, names)
        import argparse

        namespace = argparse.Namespace(input="x", **{name: "stale" for name in names})
        crypt_cli._reset_per_run_state(namespace)
        for name in names:
            self.assertFalse(getattr(namespace, name, None), name)
        self.assertEqual(namespace.input, "x")

    def test_every_underscore_attribute_the_command_line_sets_is_listed(self):
        """A new per-run note on the namespace has to be added to the reset."""
        import inspect
        import re

        source = inspect.getsource(crypt_cli)
        assigned = set(re.findall(r"\bargs\.(_[A-Za-z0-9_]+)\s*=[^=]", source))
        assigned |= set(re.findall(r'setattr\(args, "(_[A-Za-z0-9_]+)"', source))
        self.assertEqual(assigned - set(crypt_cli._PER_RUN_ATTRIBUTES), set())


if __name__ == "__main__":
    unittest.main()
