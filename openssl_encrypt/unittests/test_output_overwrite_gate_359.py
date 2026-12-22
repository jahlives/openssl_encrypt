#!/usr/bin/env python3
"""
Regression tests for gitlab#359 — an explicit ``-o/--output`` that already
exists is refused instead of being silently overwritten.

``encrypt``, ``decrypt`` and ``rekey`` handed an explicit output path straight
to the core, which opened it with a plain ``open(path, "wb")``: a typo or a
reused name destroyed an existing file (possibly the only copy of another
ciphertext) without warning. The path is now checked and reserved atomically
(O_CREAT|O_EXCL|O_NOFOLLOW) before any password is consumed or work is done;
a failed run releases the empty reservation so the retry is not blocked. The
default decrypt output name already had this protection (gitlab#349);
``--overwrite`` keeps its in-place meaning and is not affected.
"""

import contextlib
import io
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from openssl_encrypt.modules import crypt_cli

PLAINTEXT = "payload for gitlab#359\n"
PASSWORD = "Sym-Pass-359!xyz-long-enough"


def _run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    old_argv = sys.argv
    sys.argv = ["crypt.py", *argv]
    try:
        from openssl_encrypt.modules.json_output import reset_emitted

        reset_emitted()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                crypt_cli.main()
                code = 0
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    finally:
        sys.argv = old_argv
    return code, out.getvalue(), err.getvalue()


class TestExplicitOutputIsNeverSilentlyReplaced(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gate359-")
        self.plain = os.path.join(self.tmp, "data.txt")
        with open(self.plain, "w") as f:
            f.write(PLAINTEXT)
        self.other = os.path.join(self.tmp, "precious.bin")
        with open(self.other, "wb") as f:
            f.write(b"PRECIOUS CONTENT\n" * 4)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run(self, argv, password=PASSWORD):
        with mock.patch.dict(os.environ, {"OPENSSL_ENCRYPT_PASSWORD": password}):
            return _run_cli(argv)

    def _enc(self, src, dst, *extra):
        return self._run(
            [
                "encrypt",
                "-i",
                src,
                "-o",
                dst,
                "--force-password",
                "--algorithm",
                "fernet",
                "--argon2-rounds",
                "1",
                *extra,
            ]
        )

    def _precious_intact(self):
        with open(self.other, "rb") as f:
            self.assertEqual(f.read(), b"PRECIOUS CONTENT\n" * 4)

    def test_encrypt_refuses_an_existing_output(self):
        code, _, err = self._enc(self.plain, self.other)
        self.assertEqual(code, 1)
        self.assertIn("already exists", err)
        self._precious_intact()

    def test_encrypt_to_a_new_output_still_works(self):
        enc = os.path.join(self.tmp, "data.enc")
        code, _, err = self._enc(self.plain, enc)
        self.assertEqual(code, 0, err)
        self.assertTrue(os.path.getsize(enc) > 0)

    def test_decrypt_replaces_an_existing_own_output_as_1_4_9_did(self):
        """1.4 line only (gitlab#423 review): release 1.4.9 replaced an
        existing output on decrypt, and a 1.4.9 command line must not newly
        fail. The refusal stays for encrypt and rekey, and for a link, a
        hard-linked file or a file of another user."""
        enc = os.path.join(self.tmp, "data.enc")
        self.assertEqual(self._enc(self.plain, enc)[0], 0)
        code, _, err = self._run(["decrypt", "-i", enc, "-o", self.other])
        self.assertEqual(code, 0, err)
        self.assertIn("replacing existing output file", err)
        with open(self.other) as f:
            self.assertEqual(f.read(), PLAINTEXT)

    def test_decrypt_refuses_an_existing_output_with_a_second_name(self):
        enc = os.path.join(self.tmp, "data.enc")
        self.assertEqual(self._enc(self.plain, enc)[0], 0)
        os.link(self.other, os.path.join(self.tmp, "second-name.bin"))
        code, _, err = self._run(["decrypt", "-i", enc, "-o", self.other])
        self.assertEqual(code, 1)
        self.assertIn("already exists", err)
        self._precious_intact()

    def test_rekey_refuses_an_existing_output(self):
        enc = os.path.join(self.tmp, "data.enc")
        self.assertEqual(self._enc(self.plain, enc)[0], 0)
        with mock.patch.dict(os.environ, {"OPENSSL_ENCRYPT_PASSWORD": PASSWORD}):
            code, _, err = _run_cli(
                [
                    "rekey",
                    "-i",
                    enc,
                    "-o",
                    self.other,
                    "--rekey-password",
                    "Another-Pass-359!xyz",
                    "--force-password",
                ]
            )
        self.assertEqual(code, 1, err)
        self.assertIn("already exists", err)
        self._precious_intact()

    def test_symlink_at_the_output_path_is_refused(self):
        link = os.path.join(self.tmp, "link.enc")
        os.symlink(self.other, link)
        code, _, err = self._enc(self.plain, link)
        self.assertEqual(code, 1)
        self.assertIn("already exists", err)
        self._precious_intact()
        self.assertTrue(os.path.islink(link))

    def test_failed_run_releases_the_reservation(self):
        enc = os.path.join(self.tmp, "data.enc")
        self.assertEqual(self._enc(self.plain, enc)[0], 0)
        out = os.path.join(self.tmp, "out.txt")
        code, _, _ = self._run(["decrypt", "-i", enc, "-o", out], password="wrong password 359!!")
        self.assertNotEqual(code, 0)
        self.assertFalse(os.path.exists(out), "an empty reservation must not survive a failed run")
        # the retry with the right password is not blocked
        code, _, err = self._run(["decrypt", "-i", enc, "-o", out])
        self.assertEqual(code, 0, err)
        with open(out) as f:
            self.assertEqual(f.read(), PLAINTEXT)

    def test_empty_plaintext_round_trips(self):
        empty = os.path.join(self.tmp, "empty.txt")
        open(empty, "w").close()
        enc = os.path.join(self.tmp, "empty.enc")
        self.assertEqual(self._enc(empty, enc)[0], 0)
        out = os.path.join(self.tmp, "empty.out")
        code, _, err = self._run(["decrypt", "-i", enc, "-o", out])
        self.assertEqual(code, 0, err)
        self.assertTrue(os.path.exists(out), "a legitimately empty plaintext must be kept")
        self.assertEqual(os.path.getsize(out), 0)

    def test_refusal_happens_before_the_password_is_consumed(self):
        # a refused invocation must not eat the caller's one-shot credential
        with mock.patch.dict(os.environ, {"OPENSSL_ENCRYPT_PASSWORD": PASSWORD}):
            code, _, _ = _run_cli(
                [
                    "encrypt",
                    "-i",
                    self.plain,
                    "-o",
                    self.other,
                    "--force-password",
                    "--algorithm",
                    "fernet",
                    "--argon2-rounds",
                    "1",
                ]
            )
            self.assertEqual(code, 1)
            self.assertEqual(os.environ.get("OPENSSL_ENCRYPT_PASSWORD"), PASSWORD)

    def test_overwrite_in_place_is_unaffected(self):
        code, _, err = self._enc(self.plain, self.plain, "--overwrite")
        self.assertEqual(code, 0, err)
        self.assertTrue(os.path.getsize(self.plain) > 0)

    def test_device_outputs_are_unaffected(self):
        code, out, err = self._run(
            [
                "encrypt",
                "-i",
                self.plain,
                "-o",
                "/dev/null",
                "--force-password",
                "--algorithm",
                "fernet",
                "--argon2-rounds",
                "1",
            ]
        )
        self.assertEqual(code, 0, err)


class TestReviewFindingsRound1(unittest.TestCase):
    """gitlab#359 review round 1: streams by type, reservation lifetime, archives, in-place streaming."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gate359b-")
        self.plain = os.path.join(self.tmp, "data.txt")
        with open(self.plain, "w") as f:
            f.write(PLAINTEXT)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _args(self, output, action="encrypt", inp=None):
        import argparse

        return argparse.Namespace(
            action=action, output=output, input=inp or self.plain, overwrite=False, json=False
        )

    def test_fifo_output_is_not_gated(self):
        fifo = os.path.join(self.tmp, "pipe")
        os.mkfifo(fifo)
        self.assertIsNone(crypt_cli._claim_explicit_output(self._args(fifo)))
        self.assertTrue(os.path.exists(fifo))

    def test_symlink_to_a_device_is_not_gated(self):
        link = os.path.join(self.tmp, "to_null")
        os.symlink("/dev/null", link)
        self.assertIsNone(crypt_cli._claim_explicit_output(self._args(link)))
        for path in ("/dev/tty", "/proc/self/fd/1", "/dev/fd/2"):
            with self.subTest(path=path):
                self.assertIsNone(crypt_cli._claim_explicit_output(self._args(path)))

    def test_symlink_to_a_regular_file_is_still_refused(self):
        victim = os.path.join(self.tmp, "victim.bin")
        with open(victim, "wb") as f:
            f.write(b"keep me")
        link = os.path.join(self.tmp, "to_victim")
        os.symlink(victim, link)
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                crypt_cli._claim_explicit_output(self._args(link))
        with open(victim, "rb") as f:
            self.assertEqual(f.read(), b"keep me")

    def test_existing_directory_is_refused_for_a_file_output(self):
        d = os.path.join(self.tmp, "adir")
        os.mkdir(d)
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                crypt_cli._claim_explicit_output(self._args(d))

    def _run_with_atexit_capture(self, argv, env):
        registered = []
        with mock.patch.dict(os.environ, env):
            with mock.patch.object(crypt_cli.atexit, "register", side_effect=registered.append):
                code, out, err = _run_cli(argv)
        for fn in registered:
            fn()
        return code, out, err

    def test_usage_error_after_the_claim_leaves_no_reservation(self):
        # parser.error("--input is required") exits between the claim and the dispatch try
        out = os.path.join(self.tmp, "never.enc")
        code, _, err = self._run_with_atexit_capture(
            ["encrypt", "-o", out, "--force-password", "--algorithm", "fernet"],
            {"OPENSSL_ENCRYPT_PASSWORD": PASSWORD},
        )
        self.assertNotEqual(code, 0)
        self.assertFalse(os.path.exists(out), err)

    def test_policy_refusal_releases_the_reservation_in_process(self):
        # the password-policy gates exit between the claim and the dispatch try
        import argparse

        reserved = os.path.join(self.tmp, "reserved.enc")
        open(reserved, "wb").close()
        args = argparse.Namespace(json=False, _reserved_outputs=[reserved])
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                crypt_cli._exit_policy_refusal(args)
        self.assertFalse(os.path.exists(reserved))

    def test_discard_helper_keeps_non_empty_files_and_clears_the_list(self):
        empty = os.path.join(self.tmp, "empty")
        full = os.path.join(self.tmp, "full")
        open(empty, "wb").close()
        with open(full, "wb") as f:
            f.write(b"partial ciphertext")
        reserved = [empty, full, os.path.join(self.tmp, "gone")]
        crypt_cli._discard_reserved_outputs(reserved)
        self.assertEqual(reserved, [])
        self.assertFalse(os.path.exists(empty))
        self.assertTrue(os.path.exists(full))

    def test_encrypting_onto_the_own_input_never_streams(self):
        # streaming opens the output with "wb" while reading the input: same path = truncation
        from openssl_encrypt.modules.crypt_core import (
            EncryptionAlgorithm,
            decrypt_file,
            encrypt_file,
        )

        big = os.path.join(self.tmp, "big.bin")
        payload = os.urandom(4096) + b"tail-359"
        with open(big, "wb") as f:
            f.write(payload)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            encrypt_file(
                input_file=big,
                output_file=big,
                password=PASSWORD.encode(),
                algorithm=EncryptionAlgorithm.AES_GCM,
                streaming_threshold=1024,
                hash_config={"argon2": {"enabled": True, "rounds": 1}},
            )
        self.assertNotIn("streaming", err.getvalue().lower())
        out = os.path.join(self.tmp, "big.out")
        decrypt_file(input_file=big, output_file=out, password=PASSWORD.encode(), quiet=True)
        with open(out, "rb") as f:
            self.assertEqual(f.read(), payload)


@unittest.skipUnless(
    hasattr(__import__("openssl_encrypt.modules.crypt_core", fromlist=["x"]), "_archive_is_tar"),
    "directory archives exist on 1.5.x only",
)
class TestDirectoryArchiveOutputIsNotGated(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gate359c-")
        self.src = os.path.join(self.tmp, "src")
        os.makedirs(os.path.join(self.src, "sub"))
        with open(os.path.join(self.src, "sub", "a.txt"), "w") as f:
            f.write(PLAINTEXT)
        self.enc = os.path.join(self.tmp, "dir.enc")
        self.env = {"OPENSSL_ENCRYPT_PASSWORD": PASSWORD}
        with mock.patch.dict(os.environ, self.env):
            code, _, err = _run_cli(
                [
                    "encrypt",
                    "-i",
                    self.src,
                    "-o",
                    self.enc,
                    "--force-password",
                    "--algorithm",
                    "aes-gcm",
                    "--argon2-rounds",
                    "1",
                ]
            )
        self.assertEqual(code, 0, err)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _check(self, out_dir):
        # the archive keeps the top-level directory name
        with open(os.path.join(out_dir, "src", "sub", "a.txt")) as f:
            self.assertEqual(f.read(), PLAINTEXT)

    def test_decrypts_into_a_new_directory(self):
        out = os.path.join(self.tmp, "restored")
        with mock.patch.dict(os.environ, self.env):
            code, _, err = _run_cli(["decrypt", "-i", self.enc, "-o", out])
        self.assertEqual(code, 0, err)
        self.assertTrue(os.path.isdir(out))
        self._check(out)

    def test_decrypts_into_an_existing_directory(self):
        out = os.path.join(self.tmp, "existing")
        os.mkdir(out)
        with mock.patch.dict(os.environ, self.env):
            code, _, err = _run_cli(["decrypt", "-i", self.enc, "-o", out])
        self.assertEqual(code, 0, err)
        self._check(out)

    def test_existing_regular_file_is_still_refused_by_the_core_rule(self):
        out = os.path.join(self.tmp, "afile")
        with open(out, "wb") as f:
            f.write(b"not a directory")
        with mock.patch.dict(os.environ, self.env):
            code, _, err = _run_cli(["decrypt", "-i", self.enc, "-o", out])
        self.assertNotEqual(code, 0)
        with open(out, "rb") as f:
            self.assertEqual(f.read(), b"not a directory")


class TestReviewFindingsRound2(unittest.TestCase):
    """gitlab#359 review round 2: owned streams, more actions, symmetric commit, unclassifiable payloads."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gate359d-")
        self.plain = os.path.join(self.tmp, "data.txt")
        with open(self.plain, "w") as f:
            f.write(PLAINTEXT)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _args(self, output, action="encrypt", inp=None):
        import argparse

        return argparse.Namespace(
            action=action, output=output, input=inp or self.plain, overwrite=False, json=False
        )

    def test_fifo_owned_by_another_user_is_refused(self):
        fifo = os.path.join(self.tmp, "foreign-pipe")
        os.mkfifo(fifo)
        real_stat = os.stat
        me = os.getuid()

        def foreign(path, *a, **kw):
            st = real_stat(path, *a, **kw)
            if path == fifo:
                return os.stat_result(
                    (
                        st.st_mode,
                        st.st_ino,
                        st.st_dev,
                        st.st_nlink,
                        me + 1,
                        st.st_gid,
                        st.st_size,
                        st.st_atime,
                        st.st_mtime,
                        st.st_ctime,
                    )
                )
            return st

        with mock.patch.object(crypt_cli.os, "stat", side_effect=foreign):
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    crypt_cli._claim_explicit_output(self._args(fifo))
        self.assertIsNone(crypt_cli._claim_explicit_output(self._args(fifo)))  # own pipe: a sink

    def test_recovery_actions_are_gated_too(self):
        existing = os.path.join(self.tmp, "existing.bin")
        with open(existing, "wb") as f:
            f.write(b"keep")
        for action in ("recover", "add-recovery", "remove-recovery"):
            with self.subTest(action=action):
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit):
                        crypt_cli._claim_explicit_output(self._args(existing, action=action))
        with open(existing, "rb") as f:
            self.assertEqual(f.read(), b"keep")

    def test_failed_recover_releases_the_reservation_in_process(self):
        garbage = os.path.join(self.tmp, "garbage.enc")
        with open(garbage, "wb") as f:
            f.write(b"not an envelope")
        out = os.path.join(self.tmp, "recovered.txt")
        with mock.patch.dict(os.environ, {"OPENSSL_ENCRYPT_PASSWORD": PASSWORD}):
            code, _, err = _run_cli(
                ["recover", "-i", garbage, "-o", out, "--recovery-code", "0000-0000"]
            )
        self.assertNotEqual(code, 0)
        self.assertFalse(os.path.exists(out), err)

    def test_empty_plaintext_survives_a_post_write_failure_on_the_symmetric_path(self):
        empty = os.path.join(self.tmp, "empty.txt")
        open(empty, "w").close()
        enc = os.path.join(self.tmp, "empty.enc")
        out = os.path.join(self.tmp, "empty.out")
        with mock.patch.dict(os.environ, {"OPENSSL_ENCRYPT_PASSWORD": PASSWORD}):
            code, _, err = _run_cli(
                [
                    "encrypt",
                    "-i",
                    empty,
                    "-o",
                    enc,
                    "--force-password",
                    "--algorithm",
                    "fernet",
                    "--argon2-rounds",
                    "1",
                ]
            )
        self.assertEqual(code, 0, err)
        # a run consumes the one-shot env password: set it again for the decrypt
        with mock.patch.dict(os.environ, {"OPENSSL_ENCRYPT_PASSWORD": PASSWORD}):
            with mock.patch.object(
                crypt_cli,
                "_shred_input_after_success",
                side_effect=OSError("post-processing failed"),
            ):
                code, _, err = _run_cli(["decrypt", "-i", enc, "-o", out])
        self.assertNotEqual(code, 0)
        self.assertTrue(os.path.exists(out), "the committed (empty) plaintext must be kept")

    def test_unclassifiable_decrypt_input_refuses_an_existing_file_but_reserves_nothing(self):
        garbage = os.path.join(self.tmp, "garbage.enc")
        with open(garbage, "wb") as f:
            f.write(b"not an openssl_encrypt file")
        existing = os.path.join(self.tmp, "target.txt")
        with open(existing, "wb") as f:
            f.write(b"keep")
        # 1.4 line (gitlab#423 review): on decrypt the user's own regular file
        # is replaced as release 1.4.9 did - claimed, not reserved, not touched
        # here; every other action still refuses it.
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertIsNone(
                crypt_cli._claim_explicit_output(
                    self._args(existing, action="decrypt", inp=garbage)
                )
            )
            with self.assertRaises(SystemExit):
                crypt_cli._claim_explicit_output(self._args(existing, action="rekey", inp=garbage))
        with open(existing, "rb") as f:
            self.assertEqual(f.read(), b"keep")
        if crypt_cli._decrypt_input_is_directory_archive(garbage) is None:  # 1.5.x: unclassifiable
            fresh = os.path.join(self.tmp, "fresh.txt")
            self.assertIsNone(
                crypt_cli._claim_explicit_output(self._args(fresh, action="decrypt", inp=garbage))
            )
            self.assertFalse(os.path.exists(fresh))
            a_dir = os.path.join(self.tmp, "adir")
            os.mkdir(a_dir)
            self.assertIsNone(
                crypt_cli._claim_explicit_output(self._args(a_dir, action="decrypt", inp=garbage))
            )

    def test_stdin_input_is_never_read_by_the_gate(self):
        for inp in ("/dev/stdin", "-", "/proc/self/fd/0"):
            with self.subTest(inp=inp):
                with mock.patch.object(
                    crypt_cli, "extract_file_metadata", side_effect=AssertionError("read!")
                ):
                    out = os.path.join(self.tmp, "fresh-" + inp.replace("/", "_"))
                    # 1.5.x: unclassifiable -> no reservation; 1.4.x (no archives): a plain reservation
                    reserved = crypt_cli._claim_explicit_output(
                        self._args(out, action="decrypt", inp=inp)
                    )
                    self.assertIn(reserved, (None, out))


@unittest.skipUnless(
    hasattr(__import__("openssl_encrypt.modules.crypt_core", fromlist=["x"]), "_archive_is_tar"),
    "directory archives exist on 1.5.x only",
)
class TestUnclassifiableArchivesStillDecryptIntoDirectories(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gate359e-")
        self.src = os.path.join(self.tmp, "src")
        os.makedirs(os.path.join(self.src, "sub"))
        with open(os.path.join(self.src, "sub", "a.txt"), "w") as f:
            f.write(PLAINTEXT)
        self.env = {"OPENSSL_ENCRYPT_PASSWORD": PASSWORD}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _enc(self, enc, *extra):
        with mock.patch.dict(os.environ, self.env):
            code, _, err = _run_cli(
                [
                    "encrypt",
                    "-i",
                    self.src,
                    "-o",
                    enc,
                    "--force-password",
                    "--algorithm",
                    "aes-gcm",
                    "--argon2-rounds",
                    "1",
                    *extra,
                ]
            )
        self.assertEqual(code, 0, err)

    def _dec(self, enc, out, *extra):
        with mock.patch.dict(os.environ, self.env):
            code, _, err = _run_cli(["decrypt", "-i", enc, "-o", out, *extra])
        self.assertEqual(code, 0, err)
        with open(os.path.join(out, "src", "sub", "a.txt")) as f:
            self.assertEqual(f.read(), PLAINTEXT)

    def test_armored_archive_decrypts_into_a_new_directory(self):
        enc = os.path.join(self.tmp, "dir.asc")
        self._enc(enc, "--armor")
        self._dec(enc, os.path.join(self.tmp, "restored"))

    def test_keyed_hidden_archive_decrypts_into_a_new_and_an_existing_directory(self):
        enc = os.path.join(self.tmp, "dir.hid")
        self._enc(enc, "--second-password", "Second-Pass-359!")
        self._dec(enc, os.path.join(self.tmp, "restored"), "--second-password", "Second-Pass-359!")
        existing = os.path.join(self.tmp, "existing")
        os.mkdir(existing)
        self._dec(enc, existing, "--second-password", "Second-Pass-359!")

    def test_piped_stdin_is_not_drained_by_the_gate(self):
        import subprocess

        enc = os.path.join(self.tmp, "file.enc")
        plain = os.path.join(self.tmp, "p.txt")
        with open(plain, "w") as f:
            f.write(PLAINTEXT)
        with mock.patch.dict(os.environ, self.env):
            code, _, err = _run_cli(
                [
                    "encrypt",
                    "-i",
                    plain,
                    "-o",
                    enc,
                    "--force-password",
                    "--algorithm",
                    "fernet",
                    "--argon2-rounds",
                    "1",
                ]
            )
        self.assertEqual(code, 0, err)
        out = os.path.join(self.tmp, "from-stdin.txt")
        with open(enc, "rb") as pipe_in:
            r = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "openssl_encrypt.crypt",
                    "decrypt",
                    "-i",
                    "/dev/stdin",
                    "-o",
                    out,
                ],
                stdin=pipe_in,
                capture_output=True,
                text=True,
                timeout=300,
                env={**os.environ, **self.env},
            )
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(out) as f:
            self.assertEqual(f.read(), PLAINTEXT)


if __name__ == "__main__":
    unittest.main()
