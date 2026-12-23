#!/usr/bin/env python3
"""An in-place operation on an ASCII-armored file changes that file (gitlab#415).

An armored input is de-armored into a temporary copy that the rest of the run
reads. Two actions also WROTE to that copy and reported success while the
file the user named stayed as it was (measured on v1.4.9 and on both
maintenance lines):

* ``rekey -i secret.asc`` rekeyed the temporary copy, which was then removed:
  the file kept the old password, exit status 0, "Rekey completed
  successfully", and the ``--json`` document named the temporary path.
* ``decrypt -i secret.asc --overwrite`` wrote the plaintext beside the
  temporary copy in the temp directory, renamed it over the copy and removed
  it at exit: the file stayed encrypted, exit status 0.

Now the rekeyed data is armored again and installed over the user's file
before success is reported, and the decryption overwrites the user's file
from a temporary file beside it - no plaintext goes to the temp directory.
"""

import argparse
import contextlib
import io
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from unittest import mock

from openssl_encrypt.modules import crypt_cli, crypt_core
from openssl_encrypt.modules.armor import armor_file, dearmor_file, is_armored_file
from openssl_encrypt.modules.crypt_core import (
    EncryptionAlgorithm,
    decrypt_file,
    encrypt_file,
    rekey_file,
)

OLD = "Armored-In-Place-415-old!x"
NEW = "Armored-In-Place-415-new?y"
PLAINTEXT = b"gitlab#415\n" * 3
HASH_CONFIG = {"sha256": 1000}
# a key derivation of its own, so that the run does not take the default profile's
FAST = ["--algorithm", "aes-gcm", "--enable-argon2", "--argon2-rounds", "1"]
ENV = {"CRYPT_PASSWORD": OLD, "OPENSSL_ENCRYPT_REKEY_PASSWORD": NEW}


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


class _Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="armor415-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.home = os.path.join(self.tmp, "home")
        self.scratch = os.path.join(self.tmp, "scratch")
        os.mkdir(self.home)
        os.mkdir(self.scratch)
        # everything the run puts into "the temp directory" lands in scratch
        patcher = mock.patch.object(tempfile, "tempdir", self.scratch)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.asc = os.path.join(self.home, "secret.asc")

    def _make(self, armored=True, path=None):
        path = path or self.asc
        plain = os.path.join(self.tmp, "plain")
        with open(plain, "wb") as handle:
            handle.write(PLAINTEXT)
        with contextlib.redirect_stderr(io.StringIO()):
            encrypt_file(
                plain,
                path,
                OLD.encode(),
                dict(HASH_CONFIG),
                quiet=True,
                algorithm=EncryptionAlgorithm.AES_GCM,
            )
        os.unlink(plain)
        if armored:
            armor_file(path)
        with open(path, "rb") as handle:
            return handle.read()

    def _opens_with(self, path, password):
        """The plaintext ``path`` (armored or not) gives for ``password``, or None."""
        data = dearmor_file(path) if is_armored_file(path) else open(path, "rb").read()
        probe = os.path.join(self.tmp, "probe.enc")
        with open(probe, "wb") as handle:
            handle.write(data)
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                return decrypt_file(probe, None, password.encode(), quiet=True)
        except Exception:
            return None
        finally:
            os.unlink(probe)

    def _left_in_scratch(self):
        """What is in the temp directory besides de-armored CIPHERTEXT copies.

        The copy of the armored input is removed when the process ends (these
        runs stay in the test process); it must never hold plaintext.
        """
        other = []
        for name in os.listdir(self.scratch):
            path = os.path.join(self.scratch, name)
            with open(path, "rb") as handle:
                content = handle.read()
            self.assertNotIn(PLAINTEXT.splitlines()[0], content, f"plaintext in {name}")
            if not name.endswith(".dearmored"):
                other.append(name)
        return other

    def _assert_nothing_left(self):
        self.assertEqual(self._left_in_scratch(), [], "something stayed in the temp directory")
        self.assertEqual(os.listdir(self.home), ["secret.asc"])


class TestRekeyInPlace(_Case):
    def test_the_armored_file_itself_is_rekeyed(self):
        before = self._make()
        os.chmod(self.asc, 0o640)
        code, out, err = _run_cli(["rekey", "-i", self.asc, *FAST, "--json"], ENV)
        self.assertEqual(code, 0, err)
        with open(self.asc, "rb") as handle:
            after = handle.read()
        self.assertNotEqual(after, before, "the file the user named was not written")
        self.assertTrue(is_armored_file(self.asc), "the result is no longer armored")
        self.assertEqual(self._opens_with(self.asc, NEW), PLAINTEXT)
        self.assertIsNone(self._opens_with(self.asc, OLD), "the old password still opens it")
        self.assertEqual(stat.S_IMODE(os.stat(self.asc).st_mode), 0o640)
        documents = [json.loads(line) for line in out.splitlines() if line.strip()]
        self.assertEqual(len(documents), 1, out)
        self.assertEqual(documents[0]["status"], "ok")
        self.assertEqual(documents[0]["data"]["input"], self.asc)
        self.assertNotIn(self.scratch, out)
        self.assertEqual(err.count("Rekey completed successfully"), 1, err)
        self._assert_nothing_left()

    def test_output_naming_the_input_is_the_same_request(self):
        before = self._make()
        code, out, err = _run_cli(["rekey", "-i", self.asc, "-o", self.asc, *FAST, "--json"], ENV)
        self.assertEqual(code, 0, err)
        with open(self.asc, "rb") as handle:
            self.assertNotEqual(handle.read(), before)
        self.assertTrue(is_armored_file(self.asc), "binary data was written over the armored file")
        self.assertEqual(self._opens_with(self.asc, NEW), PLAINTEXT)
        self.assertIsNone(self._opens_with(self.asc, OLD))
        self.assertEqual(json.loads(out.strip().splitlines()[-1])["data"]["input"], self.asc)
        self._assert_nothing_left()

    def test_a_failed_write_back_is_no_success(self):
        before = self._make()
        with mock.patch.object(
            crypt_core, "_write_replacement_bytes", side_effect=OSError("disk full")
        ):
            code, out, err = _run_cli(["rekey", "-i", self.asc, *FAST, "--json", "--quiet"], ENV)
        self.assertEqual(code, 1)
        self.assertNotIn("Rekey completed successfully", err)
        self.assertIn("still opens with the old password", err)
        documents = [json.loads(line) for line in out.splitlines() if line.strip()]
        self.assertEqual(len(documents), 1, out)
        self.assertEqual(documents[0]["status"], "error")
        with open(self.asc, "rb") as handle:
            self.assertEqual(handle.read(), before)
        self._assert_nothing_left()

    def test_a_file_that_changed_meanwhile_is_left_alone(self):
        self._make()
        rekeyed = os.path.join(self.scratch, "copy.dearmored")
        with open(rekeyed, "wb") as handle:
            handle.write(b"rekeyed bytes")
        args = argparse.Namespace(
            input=rekeyed, _original_input=self.asc, _armored_input_sha256=b"\x00" * 32
        )
        with open(self.asc, "rb") as handle:
            before = handle.read()
        problem = crypt_cli._install_rearmored_rekey(args)
        self.assertIn("changed while it was being rekeyed", problem)
        with open(self.asc, "rb") as handle:
            self.assertEqual(handle.read(), before)
        # ... and without a digest of what was de-armored nothing is installed
        for digest in (None, "not bytes"):
            args._armored_input_sha256 = digest
            self.assertIsNotNone(crypt_cli._install_rearmored_rekey(args))
            with open(self.asc, "rb") as handle:
                self.assertEqual(handle.read(), before)
        del args._armored_input_sha256
        self.assertIsNotNone(crypt_cli._install_rearmored_rekey(args))

    def test_the_digest_is_of_the_bytes_that_were_de_armored(self):
        import hashlib

        before = self._make()
        seen = {}
        real = crypt_cli._install_rearmored_rekey

        def spy(args):
            seen["digest"] = args._armored_input_sha256
            return real(args)

        with mock.patch.object(crypt_cli, "_install_rearmored_rekey", side_effect=spy):
            code, out, err = _run_cli(["rekey", "-i", self.asc, *FAST], ENV)
        self.assertEqual(code, 0, err)
        self.assertEqual(seen["digest"], hashlib.sha256(before).digest())

    def test_a_failed_restore_points_at_the_backup(self):
        from openssl_encrypt.modules.crypt_errors import ValidationError

        self._make()
        with mock.patch.object(
            crypt_core,
            "_write_replacement_bytes",
            side_effect=ValidationError(
                "file rewrite failed and the original could not be restored"
            ),
        ):
            code, out, err = _run_cli(["rekey", "-i", self.asc, *FAST, "--quiet"], ENV)
        self.assertEqual(code, 1)
        self.assertIn("backup", err)
        self.assertNotIn("was left as it is", err)
        self.assertNotIn("Rekey completed successfully", err)

    def test_a_keyless_hidden_header_stays_hidden(self):
        from openssl_encrypt.modules.crypt_core import extract_file_metadata

        plain = os.path.join(self.tmp, "plain")
        with open(plain, "wb") as handle:
            handle.write(PLAINTEXT)
        with contextlib.redirect_stderr(io.StringIO()):
            encrypt_file(
                plain,
                self.asc,
                OLD.encode(),
                dict(HASH_CONFIG),
                quiet=True,
                algorithm=EncryptionAlgorithm.AES_GCM,
                hidden_header=True,
            )
        os.unlink(plain)
        armor_file(self.asc)
        code, out, err = _run_cli(["rekey", "-i", self.asc, *FAST], ENV)
        self.assertEqual(code, 0, err)
        self.assertTrue(is_armored_file(self.asc))
        probe = os.path.join(self.tmp, "probe.bin")
        with open(probe, "wb") as handle:
            handle.write(dearmor_file(self.asc))
        self.assertTrue(extract_file_metadata(probe)["hidden"], "the header became readable")
        os.unlink(probe)
        self.assertEqual(self._opens_with(self.asc, NEW), PLAINTEXT)

    def test_every_name_of_a_linked_file_gets_the_new_data(self):
        self._make()
        other = os.path.join(self.tmp, "second-name.asc")
        try:
            os.link(self.asc, other)
        except (OSError, NotImplementedError, AttributeError):
            self.skipTest("no hard links here")
        code, out, err = _run_cli(["rekey", "-i", self.asc, *FAST], ENV)
        self.assertEqual(code, 0, err)
        self.assertTrue(os.path.samefile(self.asc, other), "the other name was cut loose")
        self.assertEqual(self._opens_with(other, NEW), PLAINTEXT)
        self.assertIsNone(self._opens_with(other, OLD))

    def test_with_another_output_the_input_stays_and_is_named(self):
        before = self._make()
        out_path = os.path.join(self.tmp, "rekeyed.enc")
        code, out, err = _run_cli(["rekey", "-i", self.asc, "-o", out_path, *FAST, "--json"], ENV)
        self.assertEqual(code, 0, err)
        with open(self.asc, "rb") as handle:
            self.assertEqual(handle.read(), before)
        self.assertFalse(is_armored_file(out_path))
        self.assertEqual(self._opens_with(out_path, NEW), PLAINTEXT)
        self.assertIn("binary", err)
        document = json.loads(out.strip().splitlines()[-1])
        self.assertEqual(document["data"]["input"], self.asc)
        self.assertEqual(self._left_in_scratch(), [])

    def test_a_file_without_armor_is_rekeyed_as_before(self):
        path = os.path.join(self.home, "plain.enc")
        self._make(armored=False, path=path)
        code, out, err = _run_cli(["rekey", "-i", path, *FAST, "--json"], ENV)
        self.assertEqual(code, 0, err)
        self.assertEqual(self._opens_with(path, NEW), PLAINTEXT)
        self.assertEqual(json.loads(out.strip().splitlines()[-1])["data"]["input"], path)
        self.assertEqual(err.count("Rekey completed successfully"), 1, err)
        self.assertNotIn("armored", err)


class TestARefusedRekeyIsSaid(_Case):
    """A refusal from rekey_file reaches the user under --quiet and in --json."""

    def _run(self, error, *options):
        path = os.path.join(self.home, "plain.enc")
        self._make(armored=False, path=path)
        with mock.patch.object(crypt_core, "rekey_file", side_effect=error):
            return _run_cli(["rekey", "-i", path, *FAST, *options], ENV)

    def test_under_quiet_and_as_the_error_document(self):
        from openssl_encrypt.modules.crypt_errors import RekeyRefusal

        code, out, err = self._run(
            RekeyRefusal("Refusing to rekey: reason-415"), "--quiet", "--json"
        )
        self.assertEqual(code, 1)
        self.assertIn("reason-415", err)
        documents = [json.loads(line) for line in out.splitlines() if line.strip()]
        self.assertEqual(len(documents), 1, out)
        self.assertEqual(documents[0]["status"], "error")
        self.assertIn("reason-415", json.dumps(documents[0]))

    def test_another_failure_keeps_quiet_and_gets_a_document(self):
        from openssl_encrypt.modules.crypt_errors import RekeyError

        code, out, err = self._run(RekeyError("detail-415"), "--quiet", "--json")
        self.assertEqual(code, 1)
        self.assertNotIn("Rekey failed", err)
        documents = [json.loads(line) for line in out.splitlines() if line.strip()]
        self.assertEqual(len(documents), 1, out)
        self.assertEqual(documents[0]["status"], "error")
        self.assertNotIn("detail-415", out)


class TestCompletionLine(_Case):
    def test_rekey_file_keeps_the_line_back_when_asked(self):
        path = os.path.join(self.home, "plain.enc")
        for announce, expected in ((True, 1), (False, 0)):
            with self.subTest(announce=announce):
                self._make(armored=False, path=path)
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    self.assertTrue(
                        rekey_file(
                            path,
                            None,
                            OLD.encode(),
                            NEW.encode(),
                            hash_config=dict(HASH_CONFIG),
                            announce_completion=announce,
                        )
                    )
                self.assertEqual(err.getvalue().count("Rekey completed successfully"), expected)


class TestDecryptOverwrite(_Case):
    """``decrypt --overwrite`` of an armored file (the symmetric branch)."""

    def _decrypt(self, *options):
        written = []
        real = crypt_cli.decrypt_file

        def spy(input_file, output_file, *args, **kwargs):
            written.append(output_file)
            # created before the first plaintext byte: a regular file of the
            # user's own, owner-only, not something a plain open would follow
            state = os.lstat(output_file)
            self.reserved.append(
                (stat.S_ISREG(state.st_mode), stat.S_IMODE(state.st_mode), state.st_size)
            )
            return real(input_file, output_file, *args, **kwargs)

        self.reserved = []

        with mock.patch.object(crypt_cli, "decrypt_file", side_effect=spy):
            code, out, err = _run_cli(
                ["decrypt", "-i", self.asc, "--overwrite", *options], {"CRYPT_PASSWORD": OLD}
            )
        return code, out, err, written

    def test_the_users_file_holds_the_plaintext(self):
        self._make()
        os.chmod(self.asc, 0o640)
        code, out, err, written = self._decrypt()
        self.assertEqual(code, 0, err)
        with open(self.asc, "rb") as handle:
            self.assertEqual(handle.read(), PLAINTEXT, "the file the user named stayed encrypted")
        # gitlab#415 closing review: the plaintext takes the owner bits of the
        # ciphertext's mode only (it took the full mode: readable by the group
        # or by everybody)
        self.assertEqual(stat.S_IMODE(os.stat(self.asc).st_mode), 0o600)
        # no plaintext was ever written into the temp directory
        self.assertTrue(written)
        self.assertEqual(self.reserved, [(True, 0o600, 0)] * len(written))
        for path in written:
            self.assertEqual(os.path.dirname(os.path.abspath(path)), self.home, path)
        self._assert_nothing_left()

    def test_with_shred_as_well(self):
        self._make()
        code, out, err, written = self._decrypt("--shred")
        self.assertEqual(code, 0, err)
        with open(self.asc, "rb") as handle:
            self.assertEqual(handle.read(), PLAINTEXT)
        for path in written:
            self.assertEqual(os.path.dirname(os.path.abspath(path)), self.home, path)
        # true now: the path the user named holds the result
        self.assertIn("the input path now holds the result", err)
        self._assert_nothing_left()

    def test_a_wrong_password_changes_nothing(self):
        before = self._make()
        code, out, err = _run_cli(
            ["decrypt", "-i", self.asc, "--overwrite"], {"CRYPT_PASSWORD": NEW}
        )
        self.assertNotEqual(code, 0)
        with open(self.asc, "rb") as handle:
            self.assertEqual(handle.read(), before)
        self._assert_nothing_left()

    def test_a_file_without_armor_is_overwritten_as_before(self):
        self._make(armored=False)
        os.chmod(self.asc, 0o644)
        code, out, err, written = self._decrypt()
        self.assertEqual(code, 0, err)
        with open(self.asc, "rb") as handle:
            self.assertEqual(handle.read(), PLAINTEXT)
        # gitlab#415 closing review: the plaintext takes the owner bits of the
        # ciphertext's mode only (it took the full mode: readable by the group
        # or by everybody)
        self.assertEqual(stat.S_IMODE(os.stat(self.asc).st_mode), 0o600)
        self.assertEqual(self.reserved, [(True, 0o600, 0)] * len(written))
        self._assert_nothing_left()

    def test_a_name_that_is_taken_is_not_written_through(self):
        before = self._make()
        victim = os.path.join(self.tmp, "victim")
        with open(victim, "wb") as handle:
            handle.write(b"untouched")
        fixed = mock.Mock()
        fixed.hex = "0" * 32
        planted = os.path.join(self.home, ".secret.asc." + "0" * 12 + ".tmp")
        os.symlink(victim, planted)
        with mock.patch.object(crypt_cli.uuid, "uuid4", return_value=fixed):
            code, out, err = _run_cli(
                ["decrypt", "-i", self.asc, "--overwrite"], {"CRYPT_PASSWORD": OLD}
            )
        self.assertEqual(code, 1, err)
        with open(victim, "rb") as handle:
            self.assertEqual(handle.read(), b"untouched")
        with open(self.asc, "rb") as handle:
            self.assertEqual(handle.read(), before)

    def test_a_file_named_dash_is_a_file(self):
        """Only /dev/stdin is standard input for decrypt; "-" names a file
        (v1.4.9 decrypted and overwrote it)."""
        self._make(armored=False, path=os.path.join(self.home, "-"))
        here = os.getcwd()
        os.chdir(self.home)
        try:
            code, out, err = _run_cli(
                ["decrypt", "-i", "-", "--overwrite"], {"CRYPT_PASSWORD": OLD}
            )
        finally:
            os.chdir(here)
        self.assertEqual(code, 0, err)
        with open(os.path.join(self.home, "-"), "rb") as handle:
            self.assertEqual(handle.read(), PLAINTEXT)

    def test_a_reservation_that_was_swapped_is_not_written(self):
        for armored in (True, False):
            with self.subTest(armored=armored):
                before = self._make(armored=armored)
                with mock.patch.object(
                    crypt_cli, "_check_reserved_output", return_value="Too many levels of links"
                ), mock.patch.object(
                    crypt_cli, "decrypt_file", side_effect=AssertionError("plaintext written")
                ):
                    code, out, err = _run_cli(
                        ["decrypt", "-i", self.asc, "--overwrite"], {"CRYPT_PASSWORD": OLD}
                    )
                self.assertEqual(code, 1, err)
                self.assertIn("swapped between reservation and write", err)
                with open(self.asc, "rb") as handle:
                    self.assertEqual(handle.read(), before)

    def test_the_recipient_branch_reserves_its_temporary_file_too(self):
        # that branch reads a container form no writer produces any more, so
        # it is pinned by its text: reservation, registration for clean-up and
        # the re-check that every reservation gets
        import inspect

        source = inspect.getsource(crypt_cli.main_with_args)
        start = source.index("temp_dir, os.path.basename(source_input) + temp_suffix")
        block = source[start : start + 1400]
        reserve = block.index("_reserve_output_path(temp_output)")
        cleanup = block.index("temp_files_to_cleanup.append(temp_output)")
        mark = block.index("reserved_output = temp_output")
        self.assertLess(reserve, cleanup)
        self.assertLess(cleanup, mark)
        after = source[start + mark :]
        self.assertLess(
            after.index("_check_reserved_output(reserved_output)"),
            after.index("decrypt_file_asymmetric("),
        )

    def test_standard_input_has_no_file_to_overwrite(self):
        class _Unread:
            @property
            def buffer(self):
                raise AssertionError("standard input was read")

        with mock.patch.object(sys, "stdin", _Unread()), mock.patch(
            "getpass.getpass", side_effect=AssertionError("prompted")
        ):
            code, out, err = _run_cli(["decrypt", "-i", "/dev/stdin", "--overwrite"], {})
            self.assertEqual(code, 1, err)
            self.assertIn("standard input is no file", err)
            # under --json the missing -o is refused first (as before): no result either
            code, out, err = _run_cli(["decrypt", "-i", "/dev/stdin", "--overwrite", "--json"], {})
            self.assertIn(code, (1, 2), err)
            self.assertEqual(json.loads(out.strip().splitlines()[-1])["status"], "error")
        self.assertEqual(os.listdir(self.scratch), [])


if __name__ == "__main__":
    unittest.main()
