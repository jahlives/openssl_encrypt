"""gitlab#351 item 3: the password policy for NEW second, keystore and USB passwords.

``ENFORCES`` is the one line-specific fact: the 1.5 line refuses, the 1.4
line warns and continues. Passwords that open existing data are never checked.
"""

import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from openssl_encrypt.modules import keystore_cli, password_policy
from openssl_encrypt.modules.password_policy import check_additional_new_password

ENFORCES = False

WEAK = "weakpass"
STRONG = "Str0ng!Additional#Passw0rd-351"
MAIN = "M4in!Encrypt#Passw0rd-351-xyz"
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _call(*args, **kwargs):
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        result = check_additional_new_password(*args, **kwargs)
    return result, err.getvalue()


class TestCheck(unittest.TestCase):
    def test_the_line_constant(self):
        self.assertIs(password_policy.ENFORCE_ADDITIONAL_PASSWORD_POLICY, ENFORCES)

    def test_a_strong_password_passes_silently(self):
        self.assertEqual(_call(STRONG, "Keystore password"), (True, ""))

    def test_a_weak_password(self):
        result, text = _call(WEAK, "Keystore password")
        self.assertIs(result, not ENFORCES)
        self.assertIn("Keystore password", text)
        self.assertNotIn(WEAK, text)
        self.assertNotIn("Password strength:", text)
        if ENFORCES:
            self.assertIn("--force-password", text)
        else:
            self.assertIn("Warning", text)

    def test_force_accepts_anything_silently(self):
        self.assertEqual(_call(WEAK, "Keystore password", force=True), (True, ""))

    def test_bytes_and_empty_values(self):
        for value in (WEAK.encode(), bytearray(WEAK.encode()), "", b""):
            with self.subTest(value=type(value).__name__):
                result, text = _call(value, "Second password")
                self.assertIs(result, not ENFORCES)
                self.assertTrue(text)

    def test_quiet_silences_only_the_warning(self):
        result, text = _call(WEAK, "Keystore password", quiet=True)
        if ENFORCES:
            self.assertFalse(result)
            self.assertIn("validation failed", text)
        else:
            self.assertEqual((result, text), (True, ""))


class _Cli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pol351-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _run(self, *argv, module="openssl_encrypt.cli"):
        env = dict(os.environ)
        env.pop("PYTEST_CURRENT_TEST", None)
        return subprocess.run(
            [sys.executable, "-m", module, *argv],
            capture_output=True,
            text=True,
            timeout=300,
            cwd=REPO_ROOT,
            env=env,
            stdin=subprocess.DEVNULL,
        )


class TestSecondPassword(_Cli):
    def _encrypt(self, second, *extra):
        plain = os.path.join(self.tmp, "p.txt")
        with open(plain, "w") as handle:
            handle.write("second password 351\n")
        out = os.path.join(self.tmp, "p.enc")
        result = self._run(
            "encrypt",
            "-i",
            plain,
            "-o",
            out,
            "--password",
            MAIN,
            "--second-password",
            second,
            "--quick",
            *extra,
        )
        return result, out

    def test_a_weak_new_second_password(self):
        result, out = self._encrypt(WEAK)
        self.assertNotIn(WEAK, result.stderr)
        if ENFORCES:
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("Second password validation failed", result.stderr)
            self.assertFalse(os.path.exists(out))
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Warning: Second password", result.stderr)
            self.assertTrue(os.path.exists(out))

    def test_force_and_a_strong_one_are_accepted_and_decrypt_is_never_checked(self):
        result, out = self._encrypt(WEAK, "--force-password")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("Second password", result.stderr)
        back = os.path.join(self.tmp, "p.out")
        result = self._run(
            "decrypt", "-i", out, "-o", back, "--password", MAIN, "--second-password", WEAK
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("Second password", result.stderr)
        with open(back) as handle:
            self.assertEqual(handle.read(), "second password 351\n")


class TestKeystoreCommands(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pol351k-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.path = os.path.join(self.tmp, "k.pqc")

    def _main(self, *argv):
        err = io.StringIO()
        with mock.patch.object(sys, "argv", ["keystore", *argv]), contextlib.redirect_stderr(
            err
        ), contextlib.redirect_stdout(io.StringIO()):
            try:
                code = keystore_cli.main()
            except SystemExit as exit_error:
                code = exit_error.code
        return code, err.getvalue()

    def test_creating_a_keystore_with_a_weak_password(self):
        code, text = self._main("--keystore", self.path, "--keystore-password", WEAK, "create")
        self.assertNotIn(WEAK, text)
        if ENFORCES:
            self.assertEqual(code, 1)
            self.assertIn("Keystore password validation failed", text)
            self.assertFalse(os.path.exists(self.path))
        else:
            self.assertIn("Warning: Keystore password", text)
            self.assertTrue(os.path.exists(self.path))

    def test_force_creates_it_and_opening_is_never_checked(self):
        code, text = self._main(
            "--keystore", self.path, "--keystore-password", WEAK, "--force-password", "create"
        )
        self.assertTrue(os.path.exists(self.path), text)
        self.assertNotIn("Keystore password validation failed", text)
        self.assertNotIn("Warning: Keystore password", text)
        code, text = self._main("--keystore", self.path, "--keystore-password", WEAK, "list-keys")
        self.assertNotIn("validation failed", text)
        self.assertNotIn("does not meet the password policy", text)

    def test_a_weak_new_master_password(self):
        self._main("--keystore", self.path, "--keystore-password", STRONG, "create")
        with mock.patch("getpass.getpass", side_effect=[WEAK, WEAK]):
            code, text = self._main(
                "--keystore", self.path, "--keystore-password", STRONG, "change-master-password"
            )
        if ENFORCES:
            self.assertEqual(code, 1)
            self.assertIn("New keystore password validation failed", text)
            # the old password still opens it
            code, text = self._main(
                "--keystore", self.path, "--keystore-password", STRONG, "list-keys"
            )
            self.assertNotIn("rror", text)
        else:
            self.assertIn("Warning: New keystore password", text)

    def test_the_usb_master_password(self):
        args = SimpleNamespace(
            password=WEAK,
            password_file=None,
            usb_path=os.path.join(self.tmp, "usb"),
            security_profile="standard",
            force_password=False,
            quiet=False,
        )
        err = io.StringIO()
        creator = mock.MagicMock()
        with contextlib.redirect_stderr(err), mock.patch.object(
            keystore_cli, "_new_password_refused", wraps=keystore_cli._new_password_refused
        ) as gate:
            try:
                code = keystore_cli.handle_create_usb_command(args)
            except Exception:  # the drive creation itself is not under test
                code = None
        gate.assert_called_once()
        self.assertEqual(gate.call_args[0][2], "USB master password")
        self.assertNotIn(WEAK, err.getvalue())
        if ENFORCES:
            self.assertEqual(code, 1)
            self.assertIn("USB master password validation failed", err.getvalue())
            self.assertFalse(os.path.exists(args.usb_path))
        else:
            self.assertIn("Warning: USB master password", err.getvalue())
        del creator


NOT_TEXT = b"\xff\xfe\x80"  # a second password that is no UTF-8


class TestPasswordsThatAreNotText(_Cli):
    """gitlab#351 review: arbitrary bytes must neither crash nor be quoted."""

    def _encrypt_with_fd(self, secret: bytes, *extra, env_extra=None):
        plain = os.path.join(self.tmp, "p.txt")
        with open(plain, "w") as handle:
            handle.write("not text 351\n")
        out = os.path.join(self.tmp, "p.enc")
        argv = ["encrypt", "-i", plain, "-o", out, "--password", MAIN, "--quick", *extra]
        env = dict(os.environ)
        env.pop("PYTEST_CURRENT_TEST", None)
        pass_fds = ()
        read_fd = None
        if env_extra is None:
            read_fd, write_fd = os.pipe()
            os.write(write_fd, secret)
            os.close(write_fd)
            argv += ["--second-password-fd", str(read_fd)]
            pass_fds = (read_fd,)
        else:
            env = {os.fsencode(k): os.fsencode(v) for k, v in env.items()}
            env.update(env_extra)
        try:
            result = subprocess.run(
                [sys.executable, "-m", "openssl_encrypt.cli", *argv],
                capture_output=True,
                timeout=300,
                cwd=REPO_ROOT,
                env=env,
                stdin=subprocess.DEVNULL,
                pass_fds=pass_fds,
            )
        finally:
            if read_fd is not None:
                os.close(read_fd)
        return result, out

    def _assert_clean(self, result):
        text = result.stderr.decode("utf-8", "replace")
        self.assertNotIn("Traceback", text)
        self.assertNotIn("UnicodeEncodeError", text)
        self.assertNotIn("\\udc", text)
        self.assertNotIn("can't encode", text)
        return text

    def test_bytes_from_a_descriptor(self):
        result, out = self._encrypt_with_fd(NOT_TEXT)
        text = self._assert_clean(result)
        if ENFORCES:
            self.assertEqual(result.returncode, 1, text)
            self.assertIn("Second password validation failed", text)
            self.assertFalse(os.path.exists(out))
        else:
            self.assertEqual(result.returncode, 0, text)
            self.assertIn("Warning: Second password", text)
            self.assertTrue(os.path.exists(out))

    def test_forced_bytes_from_a_descriptor_encrypt(self):
        result, out = self._encrypt_with_fd(NOT_TEXT, "--force-password")
        text = self._assert_clean(result)
        self.assertEqual(result.returncode, 0, text)
        self.assertTrue(os.path.exists(out))

    def test_bytes_from_the_environment_where_that_channel_exists(self):
        from openssl_encrypt.modules import crypt_cli

        name = getattr(crypt_cli, "SECOND_PASSWORD_ENV", None)
        if name is None:
            self.skipTest("this line has no second-password environment variable")
        # --hidden-header: without it the variable is ignored and the path
        # under test is never reached
        result, out = self._encrypt_with_fd(
            b"", "--hidden-header", env_extra={os.fsencode(name): NOT_TEXT}
        )
        text = self._assert_clean(result)
        self.assertNotIn("was set but ignored", text)
        if ENFORCES:
            self.assertEqual(result.returncode, 1, text)
        else:
            self.assertEqual(result.returncode, 0, text)
            self.assertIn("Warning: Second password", text)
            self.assertTrue(os.path.exists(out))

    def test_bytes_on_the_command_line(self):
        plain = os.path.join(self.tmp, "p.txt")
        with open(plain, "w") as handle:
            handle.write("not text 351\n")
        out = os.path.join(self.tmp, "p.enc")
        env = dict(os.environ)
        env.pop("PYTEST_CURRENT_TEST", None)
        argv = [
            os.fsencode(part)
            for part in (
                sys.executable,
                "-m",
                "openssl_encrypt.cli",
                "encrypt",
                "-i",
                plain,
                "-o",
                out,
                "--password",
                MAIN,
                "--quick",
                "--second-password",
            )
        ] + [NOT_TEXT]
        result = subprocess.run(
            argv, capture_output=True, timeout=300, cwd=REPO_ROOT, env=env, stdin=subprocess.DEVNULL
        )
        text = self._assert_clean(result)
        if ENFORCES:
            self.assertEqual(result.returncode, 1, text)
            self.assertFalse(os.path.exists(out))
        else:
            self.assertEqual(result.returncode, 0, text)
            self.assertTrue(os.path.exists(out))

    def test_text_second_passwords_encode_as_before(self):
        from openssl_encrypt.modules.crypt_cli import _second_password_bytes

        for value in ("second-cli-pw", "pässwörd-ünïcode", "密码-пароль", "tab\tand space", ""):
            with self.subTest(value=value):
                self.assertEqual(_second_password_bytes(value), value.encode("utf-8"))
        # what argv / the environment decoded with surrogateescape stays the same bytes
        self.assertEqual(
            _second_password_bytes(NOT_TEXT.decode("utf-8", "surrogateescape")), NOT_TEXT
        )

    def test_text_that_cannot_be_encoded_ends_cleanly(self):
        from openssl_encrypt.modules.crypt_cli import _second_password_bytes

        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as caught:
            _second_password_bytes("abc\ud800def")
        self.assertEqual(caught.exception.code, 2)
        self.assertNotIn("d800", err.getvalue())
        self.assertNotIn("abc", err.getvalue())

    def test_the_check_itself_never_raises_or_quotes(self):
        class Exploding:
            def validate_password(self, *_args, **_kwargs):
                raise UnicodeEncodeError("utf-8", "\udcff", 0, 1, "surrogates not allowed")

        result, text = _call(NOT_TEXT, "Second password", policy=Exploding())
        self.assertIs(result, not ENFORCES)
        self.assertIn("not valid text", text)
        self.assertNotIn("udcff", text)
        self.assertNotIn("surrogates", text)

    def test_the_common_password_list_ignores_what_is_not_text(self):
        checker = password_policy.CommonPasswordChecker()
        self.assertFalse(checker.is_common_password("\udcff\udcfe"))
        self.assertTrue(checker.is_common_password("password"))


class TestForceAndPolicyOptions(unittest.TestCase):
    def test_force_does_not_depend_on_a_usable_policy(self):
        args = SimpleNamespace(custom_password_list="/nonexistent/list-351", force_password=True)
        self.assertEqual(_call(WEAK, "Keystore password", force=True, args=args), (True, ""))

    def test_a_policy_that_cannot_be_built_is_a_clean_answer(self):
        args = SimpleNamespace(custom_password_list="/nonexistent/list-351")
        result, text = _call(STRONG, "Keystore password", args=args)
        self.assertNotIn("Traceback", text)
        if password_policy.CUSTOM_PASSWORD_LIST_MUST_LOAD:
            self.assertFalse(result)
            self.assertIn("cannot be applied", text)
        else:
            self.assertTrue(result)

    def test_the_options_of_the_command_line_select_the_policy(self):
        modest = "lowercase-only-pw"
        result, _text = _call(modest, "Keystore password", quiet=True)
        self.assertIs(result, not ENFORCES)
        args = SimpleNamespace(password_policy="minimal", quiet=True)
        self.assertEqual(_call(modest, "Keystore password", args=args, quiet=True), (True, ""))

    def test_stand_in_arguments_fall_back_to_the_standard_policy(self):
        policy = password_policy.policy_from_args(mock.MagicMock())
        self.assertEqual(policy.min_length, password_policy.PasswordPolicy("standard").min_length)
        policy = password_policy.policy_from_args(SimpleNamespace(min_password_length=True))
        self.assertEqual(policy.min_length, password_policy.PasswordPolicy("standard").min_length)

    def test_the_keystore_gates_hand_the_options_on(self):
        import inspect

        from openssl_encrypt.modules import crypt_cli, keystore_utils

        for function in (
            keystore_cli._new_password_refused,
            keystore_utils.auto_generate_pqc_key,
            crypt_cli._gate_additional_new_password,
        ):
            self.assertIn("args=args", inspect.getsource(function), function.__name__)


class TestConfirmedPromptWithAnUnusablePolicy(unittest.TestCase):
    """Third review: the confirmed encrypt prompt must not ask again for ever."""

    def test_the_prompt_is_asked_once(self):
        from openssl_encrypt.modules import crypt_cli

        tmp = tempfile.mkdtemp(prefix="pol351p-")
        self.addCleanup(shutil.rmtree, tmp, True)
        plain = os.path.join(tmp, "p.txt")
        with open(plain, "w") as handle:
            handle.write("confirmed prompt\n")
        out = os.path.join(tmp, "p.enc")
        asked = []

        def answer(prompt="", *args, **kwargs):
            asked.append(prompt)
            if len(asked) > 6:
                raise AssertionError("the prompt keeps coming back")
            return STRONG

        argv = [
            "crypt",
            "encrypt",
            "-i",
            plain,
            "-o",
            out,
            "--algorithm",
            "aes-gcm",
            "--custom-password-list",
            os.path.join(tmp, "no-such-list.txt"),
        ]
        err = io.StringIO()
        environment = {k: v for k, v in os.environ.items() if k != "CRYPT_PASSWORD"}
        with mock.patch.object(sys, "argv", argv), mock.patch.object(
            crypt_cli.getpass, "getpass", answer
        ), mock.patch.dict(os.environ, environment, clear=True), contextlib.redirect_stderr(
            err
        ), contextlib.redirect_stdout(
            io.StringIO()
        ):
            try:
                code = crypt_cli.main()
            except SystemExit as exit_error:
                code = exit_error.code
        self.assertEqual(len(asked), 2, err.getvalue()[-1500:])
        if ENFORCES:
            self.assertEqual(code, 1, err.getvalue()[-1500:])
            self.assertFalse(os.path.exists(out))
        else:
            self.assertTrue(os.path.exists(out), err.getvalue()[-1500:])


class TestLiveUsbCommand(_Cli):
    """The command users run: ``openssl-encrypt create-usb``."""

    def test_a_weak_new_master_password(self):
        drive = os.path.join(self.tmp, "drive")
        os.mkdir(drive)
        result = self._run("create-usb", "--usb-path", drive, "--password", WEAK, "--yes")
        self.assertNotIn(WEAK, result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        if ENFORCES:
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("USB master password validation failed", result.stderr)
            self.assertEqual(os.listdir(drive), [])
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Warning: USB master password", result.stderr)
            self.assertTrue(os.listdir(drive))

    def test_force_creates_the_drive_without_a_word_about_the_policy(self):
        drive = os.path.join(self.tmp, "drive")
        os.mkdir(drive)
        result = self._run(
            "create-usb", "--usb-path", drive, "--password", WEAK, "--yes", "--force-password"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("USB master password", result.stderr)
        self.assertTrue(os.listdir(drive))

    def test_a_weak_manifest_password(self):
        """Second review: the manifest password is a new password on every creation."""
        drive = os.path.join(self.tmp, "drive")
        os.mkdir(drive)
        result = self._run(
            "create-usb",
            "--usb-path",
            drive,
            "--password",
            STRONG,
            "--manifest-password",
            WEAK,
            "--yes",
        )
        self.assertNotIn(WEAK, result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertNotIn("USB master password", result.stderr)
        if ENFORCES:
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("USB manifest password validation failed", result.stderr)
            self.assertEqual(os.listdir(drive), [])
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Warning: USB manifest password", result.stderr)
            self.assertTrue(os.listdir(drive))

    def test_a_new_rekey_password_under_a_policy_that_cannot_be_built(self):
        from openssl_encrypt.modules import crypt_cli

        args = SimpleNamespace(custom_password_list="/nonexistent/list-351b")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            verdict = crypt_cli._check_new_password_policy(args, STRONG, "New password")
        self.assertNotIn("Traceback", err.getvalue())
        self.assertNotIn(STRONG, err.getvalue())
        if password_policy.CUSTOM_PASSWORD_LIST_MUST_LOAD:
            self.assertFalse(verdict)
            self.assertIn("cannot be applied", err.getvalue())
        else:
            self.assertTrue(verdict)
        args.force_password = True
        self.assertTrue(crypt_cli._check_new_password_policy(args, WEAK, "New password"))

    def test_a_drive_that_keeps_its_keystore_is_opened_not_created(self):
        from openssl_encrypt.modules.portable_media.usb_creator import drive_keeps_a_keystore

        drive = os.path.join(self.tmp, "drive")
        config = os.path.join(drive, "openssl_encrypt_portable", "config")
        os.makedirs(config)
        self.assertFalse(drive_keeps_a_keystore(drive))
        with open(os.path.join(config, "keystore.encrypted"), "wb") as handle:
            handle.write(b"sealed")
        self.assertTrue(drive_keeps_a_keystore(drive))
        self.assertTrue(drive_keeps_a_keystore(drive, os.path.join(self.tmp, "missing.pqc")))
        replacement = os.path.join(self.tmp, "new.pqc")
        with open(replacement, "wb") as handle:
            handle.write(b"x")
        self.assertFalse(drive_keeps_a_keystore(drive, replacement))


class TestCustomListBounds(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pol351l-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _checker(self, path):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            try:
                return password_policy.CommonPasswordChecker(path), err.getvalue()
            except Exception as error:  # the refusing line raises
                return error, err.getvalue()

    def test_every_kind_of_line_ending_separates_entries(self):
        path = os.path.join(self.tmp, "list")
        with open(path, "wb") as handle:
            handle.write(b"first-entry\rsecond-entry\r\nthird-entry\nfourth-entry")
        checker, _text = self._checker(path)
        for word in ("first-entry", "second-entry", "third-entry", "fourth-entry"):
            self.assertTrue(checker.is_common_password(word), word)
        self.assertFalse(checker.is_common_password("first-entry\rsecond-entry"))

    def test_the_number_of_entries_is_bounded(self):
        path = os.path.join(self.tmp, "list")
        with open(path, "w") as handle:
            handle.write("".join(f"entry-number-{index}\n" for index in range(50)))
        with mock.patch.object(password_policy, "MAX_PASSWORD_LIST_ENTRIES", 10):
            result, text = self._checker(path)
        self.assertIn("more than 10 entries", text)
        if password_policy.CUSTOM_PASSWORD_LIST_MUST_LOAD:
            self.assertIsInstance(result, Exception)
        else:
            self.assertFalse(result.is_common_password("entry-number-3"))

    def test_a_list_without_line_endings_stays_inside_the_size_bound(self):
        path = os.path.join(self.tmp, "list")
        with open(path, "wb") as handle:
            handle.write(b"a" * (3 * 1024 * 1024))
        with mock.patch.object(password_policy, "MAX_PASSWORD_LIST_BYTES", 2 * 1024 * 1024):
            _result, text = self._checker(path)
        self.assertIn("larger than", text)

    def test_a_pipe_as_the_list(self):
        import threading

        path = os.path.join(self.tmp, "fifo")
        os.mkfifo(path)
        if password_policy.PASSWORD_LIST_MUST_BE_REGULAR:
            result, text = self._checker(path)  # must return at once, not hang
            self.assertIsInstance(result, Exception)
            self.assertIn("not a regular file", text)
            return

        def feed():
            with open(path, "wb") as handle:
                handle.write(b"from-the-pipe\nanother-entry\n")

        writer = threading.Thread(target=feed, daemon=True)
        writer.start()
        checker, _text = self._checker(path)
        writer.join(10)
        self.assertTrue(checker.is_common_password("from-the-pipe"))


class TestWordListReader(unittest.TestCase):
    """gitlab#351 second review: bounded lines, one read per process."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pol351l-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        saved = dict(password_policy.CommonPasswordChecker._LOADED_LISTS)
        password_policy.CommonPasswordChecker._LOADED_LISTS.clear()
        self.addCleanup(password_policy.CommonPasswordChecker._LOADED_LISTS.update, saved)
        self.addCleanup(password_policy.CommonPasswordChecker._LOADED_LISTS.clear)

    @staticmethod
    def _lines(data: bytes, block: int = 1024 * 1024):
        handle = io.BytesIO(data)
        real_read = handle.read
        handle.read = lambda _size=-1: real_read(block)
        return list(password_policy.CommonPasswordChecker._list_lines(handle, 1 << 30))

    def test_line_endings_as_in_text_mode(self):
        data = b"alpha\nbravo\r\ncharlie\rdelta\n\nlast"
        expected = [b"alpha", b"bravo", b"charlie", b"delta", b"", b"last"]
        for block in (1, 2, 3, 5, 7, 1024):
            with self.subTest(block=block):
                self.assertEqual(self._lines(data, block), expected)

    def test_a_line_ending_split_across_two_reads_is_one_ending(self):
        self.assertEqual(self._lines(b"ab\r\ncd", 3), [b"ab", b"cd"])
        self.assertEqual(self._lines(b"ab\r\rcd", 3), [b"ab", b"", b"cd"])

    def test_overlong_lines_are_dropped_and_the_rest_is_kept(self):
        longest = password_policy.CommonPasswordChecker.MAX_LIST_LINE_BYTES
        data = b"before\n" + b"x" * (longest + 1) + b"\nexact" + b"y" * (longest - 5) + b"\nafter"
        for block in (64, 4096, 1024 * 1024):
            with self.subTest(block=block):
                lines = self._lines(data, block)
                self.assertEqual(lines[0], b"before")
                self.assertEqual(len(lines[1]), longest)
                self.assertEqual(lines[2], b"after")
                self.assertEqual(len(lines), 3)

    def test_a_list_without_line_endings_is_read_in_linear_time(self):
        import time

        data = b"z" * (48 * 1024 * 1024)
        started = time.monotonic()
        self.assertEqual(self._lines(data), [])
        # the quadratic reader copied ~1 GiB for this input (tens of seconds)
        self.assertLess(time.monotonic() - started, 5)

    def test_a_regular_list_is_read_once_and_again_after_it_changed(self):
        path = os.path.join(self.tmp, "words.txt")
        with open(path, "w") as handle:
            handle.write("Correct-Horse-1\n")
        real_open = os.open
        opened = []

        def counting_open(target, *args, **kwargs):
            if target == path:
                opened.append(target)
            return real_open(target, *args, **kwargs)

        with mock.patch("os.open", side_effect=counting_open):
            first = password_policy.CommonPasswordChecker(path)
            second = password_policy.CommonPasswordChecker(path)
            self.assertEqual(len(opened), 1)
            self.assertTrue(first.is_common_password("Correct-Horse-1"))
            self.assertTrue(second.is_common_password("Correct-Horse-1"))
            with open(path, "w") as handle:
                handle.write("Another-Entry-22\nand-one-more-333\n")
            third = password_policy.CommonPasswordChecker(path)
            self.assertEqual(len(opened), 2)
            self.assertTrue(third.is_common_password("Another-Entry-22"))
            self.assertFalse(third.is_common_password("Correct-Horse-1"))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs a FIFO")
    def test_a_pipe_is_read_once_and_applies_to_every_check(self):
        if password_policy.PASSWORD_LIST_MUST_BE_REGULAR:
            self.skipTest("this line refuses a list that is not a regular file")
        import threading

        path = os.path.join(self.tmp, "words.fifo")
        os.mkfifo(path)

        def feed():
            with open(path, "w") as handle:
                handle.write("Piped-Entry-4444\n")

        writer = threading.Thread(target=feed, daemon=True)
        writer.start()
        first = password_policy.CommonPasswordChecker(path)
        writer.join(10)
        # nobody writes any more: a second open would block for ever
        second = password_policy.CommonPasswordChecker(path)
        self.assertTrue(first.is_common_password("Piped-Entry-4444"))
        self.assertTrue(second.is_common_password("Piped-Entry-4444"))

    def test_a_source_that_gives_nothing_is_not_a_loaded_list(self):
        if password_policy.PASSWORD_LIST_MUST_BE_REGULAR:
            self.skipTest("this line refuses a list that is not a regular file")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            first = password_policy.CommonPasswordChecker(os.devnull)
            second = password_policy.CommonPasswordChecker(os.devnull)
        self.assertIn("is not used", err.getvalue())
        self.assertEqual(err.getvalue().count("is not used"), 2)
        # the default lists stand in, as the warning says
        self.assertTrue(first.is_common_password("password"))
        self.assertTrue(second.is_common_password("password"))


if __name__ == "__main__":
    unittest.main()
