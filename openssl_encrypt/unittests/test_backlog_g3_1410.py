"""Keystore residuals of the final 1.4.10 batch (gitlab#382, #381 item 11, #385).

Covers: serialised and atomic keystore writes, refusal of a save over a file
somebody else replaced, the state of an object after an interrupted password
change, the keystore options of the ``encrypt`` / ``decrypt`` sub-commands,
the cap on dual-encrypted key candidates, the single keystore password
prompt, the reasons ``encrypt`` prints when it aborts, and the keyfile
messages.
"""

import argparse
import base64
import contextlib
import errno
import json
import os
import stat
import subprocess
import sys
import textwrap
import time
from unittest import mock

import pytest

from openssl_encrypt.modules import keystore_cli, keystore_utils
from openssl_encrypt.modules.crypt_errors import KeystoreError
from openssl_encrypt.modules.keystore_cli import (
    KeystoreBusyError,
    KeystoreChangedError,
    PQCKeystore,
    add_key_to_keystore,
    keystore_write_lock,
)

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
KS_PASSWORD = "Keystore-pw-9!x#22"
FILE_PASSWORD = "File-pw-7!x#33-long"


def _new_keystore(path) -> PQCKeystore:
    keystore = PQCKeystore(str(path))
    keystore.create_keystore(KS_PASSWORD)
    return keystore


def _add(keystore: PQCKeystore, **kwargs) -> str:
    return keystore.add_key(
        algorithm="ml-kem-768",
        public_key=os.urandom(32),
        private_key=os.urandom(64),
        description="test",
        **kwargs,
    )


def _keys_on_disk(path) -> set:
    keystore = PQCKeystore(str(path))
    keystore.load_keystore(KS_PASSWORD)  # also verifies the integrity MAC
    try:
        return {entry["key_id"] for entry in keystore.list_keys()}
    finally:
        keystore.close()


def _temp_leftovers(directory) -> list:
    return sorted(name for name in os.listdir(directory) if name.endswith(".tmp"))


class TestAtomicSave:
    def test_a_failed_save_leaves_no_temporary_file(self, tmp_path):
        path = tmp_path / "ks.pqc"
        keystore = _new_keystore(path)
        before = path.read_bytes()
        _add(keystore)
        with mock.patch.object(keystore_cli.os, "replace", side_effect=OSError(errno.EIO, "boom")):
            with pytest.raises(OSError):
                keystore.save_keystore()
        assert _temp_leftovers(tmp_path) == []
        assert path.read_bytes() == before

    def test_the_fixed_temporary_name_is_not_used(self, tmp_path):
        path = tmp_path / "ks.pqc"
        keystore = _new_keystore(path)
        planted = tmp_path / "ks.pqc.tmp"
        planted.write_text("somebody else's half-written keystore")
        _add(keystore)
        keystore.save_keystore()
        assert planted.read_text() == "somebody else's half-written keystore"
        assert _temp_leftovers(tmp_path) == ["ks.pqc.tmp"]

    def test_the_saved_file_is_owner_only(self, tmp_path):
        path = tmp_path / "ks.pqc"
        _new_keystore(path)
        assert os.stat(path).st_mode & 0o077 == 0


class TestLostUpdateIsRefused:
    def test_a_save_over_a_file_replaced_by_another_writer_is_refused(self, tmp_path):
        path = tmp_path / "ks.pqc"
        _new_keystore(path).close()
        first = PQCKeystore(str(path))
        first.load_keystore(KS_PASSWORD)
        second = PQCKeystore(str(path))
        second.load_keystore(KS_PASSWORD)
        kept = _add(second)
        second.save_keystore()
        _add(first)
        with pytest.raises(KeystoreChangedError):
            first.save_keystore()
        assert _keys_on_disk(path) == {kept}
        assert _temp_leftovers(tmp_path) == []

    def test_one_object_can_save_repeatedly(self, tmp_path):
        path = tmp_path / "ks.pqc"
        keystore = _new_keystore(path)
        ids = set()
        for _ in range(3):
            ids.add(_add(keystore))
            keystore.save_keystore()
        assert _keys_on_disk(path) == ids

    def test_creating_over_a_file_that_appeared_meanwhile_is_refused(self, tmp_path):
        path = tmp_path / "ks.pqc"
        _new_keystore(path).close()
        late = PQCKeystore(str(path))
        with mock.patch.object(keystore_cli.os.path, "exists", return_value=False):
            with pytest.raises(KeystoreError):
                late.create_keystore(KS_PASSWORD)
        assert _keys_on_disk(path) == set()


_WRITER = textwrap.dedent("""
    import os, sys
    from openssl_encrypt.modules.keystore_cli import add_key_to_keystore
    key_id = add_key_to_keystore(
        sys.argv[1], "ml-kem-768", os.urandom(32), os.urandom(64), sys.argv[2],
        description="writer", quiet=True,
    )
    sys.stdout.write(key_id)
    """)


class TestConcurrentWriters:
    def test_no_key_is_lost_when_several_processes_add_keys(self, tmp_path):
        path = tmp_path / "ks.pqc"
        _new_keystore(path).close()
        env = dict(os.environ, PYTHONPATH=REPO_ROOT, OMP_NUM_THREADS="1", OPENBLAS_NUM_THREADS="1")
        writers = [
            subprocess.Popen(
                [sys.executable, "-c", _WRITER, str(path), KS_PASSWORD],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
                cwd=str(tmp_path),
            )
            for _ in range(6)
        ]
        written = set()
        for writer in writers:
            out, err = writer.communicate(timeout=300)
            assert writer.returncode == 0, err[-2000:]
            written.add(out.strip().splitlines()[-1])
        assert len(written) == 6
        assert _keys_on_disk(path) == written
        assert _temp_leftovers(tmp_path) == []


class TestLockBehaviour:
    def test_the_lock_is_reentrant_within_a_thread(self, tmp_path):
        path = tmp_path / "ks.pqc"
        keystore = _new_keystore(path)
        with keystore_write_lock(str(path)) as outer:
            with keystore_write_lock(str(path)) as inner:
                _add(keystore)
                keystore.save_keystore()
        assert outer is True and inner is True

    def test_a_lock_held_elsewhere_ends_in_an_error_not_in_a_write(self, tmp_path):
        import fcntl

        path = tmp_path / "ks.pqc"
        keystore = _new_keystore(path)
        before = path.read_bytes()
        _add(keystore)
        other = os.open(str(path) + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(other, fcntl.LOCK_EX)
            with mock.patch.object(keystore_cli, "KEYSTORE_LOCK_TIMEOUT", 0.3):
                with pytest.raises(KeystoreBusyError):
                    keystore.save_keystore()
            assert path.read_bytes() == before
        finally:
            os.close(other)
        keystore.save_keystore()  # free again: the same object can now write
        assert len(_keys_on_disk(path)) == 1

    def test_a_file_system_without_locks_does_not_block_the_keystore(self, tmp_path):
        path = tmp_path / "ks.pqc"
        with mock.patch.object(
            keystore_cli.fcntl, "flock", side_effect=OSError(errno.ENOLCK, "no locks")
        ):
            keystore = _new_keystore(path)
            key_id = _add(keystore)
            keystore.save_keystore()
            with keystore_write_lock(str(path)) as held:
                assert held is False
        assert _keys_on_disk(path) == {key_id}

    def test_an_unusable_lock_path_does_not_block_the_keystore(self, tmp_path):
        path = tmp_path / "ks.pqc"
        os.mkdir(str(path) + ".lock")
        keystore = _new_keystore(path)
        key_id = _add(keystore)
        keystore.save_keystore()
        assert _keys_on_disk(path) == {key_id}

    def test_a_keystore_in_a_read_only_directory_still_opens(self, tmp_path):
        if os.geteuid() == 0:
            pytest.skip("root ignores directory permissions")
        directory = tmp_path / "ro"
        directory.mkdir()
        path = directory / "ks.pqc"
        keystore = _new_keystore(path)
        key_id = _add(keystore)
        keystore.save_keystore()
        os.unlink(str(path) + ".lock")
        os.chmod(directory, 0o500)
        try:
            assert _keys_on_disk(path) == {key_id}
            with keystore_write_lock(str(path)) as held:
                assert held is False
        finally:
            os.chmod(directory, 0o700)


class TestChangeMasterPassword:
    def test_an_interrupt_after_the_replace_leaves_the_object_on_the_new_password(self, tmp_path):
        path = tmp_path / "ks.pqc"
        keystore = _new_keystore(path)
        key_id = _add(keystore)
        keystore.save_keystore()
        real_replace = os.replace

        def replace_then_interrupt(source, target, **where):
            # "where": the directory descriptors of a save by descriptor (gitlab#405)
            real_replace(source, target, **where)
            raise KeyboardInterrupt()

        with mock.patch.object(keystore_cli.os, "replace", side_effect=replace_then_interrupt):
            with pytest.raises(KeyboardInterrupt):
                keystore.change_master_password(KS_PASSWORD, "New-master-pw-4!z#88")
        # the file is sealed under the new password ...
        fresh = PQCKeystore(str(path))
        fresh.load_keystore("New-master-pw-4!z#88")
        fresh.close()
        # ... and the object that was interrupted still writes a valid keystore
        keystore.set_default_key(key_id)
        again = PQCKeystore(str(path))
        again.load_keystore("New-master-pw-4!z#88")
        assert {entry["key_id"] for entry in again.list_keys()} == {key_id}
        again.close()
        assert _temp_leftovers(tmp_path) == []

    def test_a_failed_save_keeps_the_old_password_and_leaves_no_temporary_file(self, tmp_path):
        path = tmp_path / "ks.pqc"
        keystore = _new_keystore(path)
        key_id = _add(keystore)
        keystore.save_keystore()
        with mock.patch.object(keystore_cli.os, "replace", side_effect=OSError(errno.EIO, "boom")):
            with pytest.raises(OSError):
                keystore.change_master_password(KS_PASSWORD, "New-master-pw-4!z#88")
        assert _temp_leftovers(tmp_path) == []
        assert _keys_on_disk(path) == {key_id}
        keystore.set_default_key(key_id)  # old state restored: still writes
        assert _keys_on_disk(path) == {key_id}


class TestShownAndDeadCode:
    def test_long_values_with_the_same_start_and_length_print_differently(self):
        first = keystore_cli._shown("a" * 200 + "b" * 50)
        second = keystore_cli._shown("a" * 200 + "c" * 50)
        assert first != second
        assert first.startswith("a" * 200 + "...(+50 chars, sha256:")
        assert keystore_cli._shown("short") == "short"

    def test_the_unused_delete_fallback_is_gone(self):
        assert not hasattr(keystore_cli, "secure_delete_file")
        assert callable(keystore_cli.eprint)


def _cli(*argv, cwd):
    env = dict(os.environ, PYTHONPATH=REPO_ROOT)
    return subprocess.run(
        [sys.executable, "-m", "openssl_encrypt.cli", *argv],
        capture_output=True,
        text=True,
        timeout=300,
        cwd=str(cwd),
        env=env,
        stdin=subprocess.DEVNULL,
    )


class TestSubCommandKeystoreOptions:
    def test_encrypt_keystore_path_stores_the_key_and_decrypt_finds_it(self, tmp_path):
        source = tmp_path / "in.txt"
        source.write_text("keystore round trip")
        keystore = tmp_path / "ks.pqc"
        result = _cli(
            "encrypt",
            "-i",
            str(source),
            "-o",
            str(tmp_path / "out.enc"),
            "--algorithm",
            "ml-kem-768-hybrid",
            "--keystore-path",
            str(keystore),
            "--auto-create-keystore",
            "--keystore-password",
            KS_PASSWORD,
            "--password",
            FILE_PASSWORD,
            "--force-password",
            "--quick",
            cwd=tmp_path,
        )
        assert result.returncode == 0, result.stderr[-3000:]
        assert keystore.exists(), "the option was ignored: the key went nowhere"
        assert len(_keys_on_disk(keystore)) == 1
        result = _cli(
            "decrypt",
            "-i",
            str(tmp_path / "out.enc"),
            "-o",
            str(tmp_path / "out.txt"),
            "--keystore",
            str(keystore),
            "--keystore-password",
            KS_PASSWORD,
            "--password",
            FILE_PASSWORD,
            cwd=tmp_path,
        )
        assert result.returncode == 0, result.stderr[-3000:]
        assert (tmp_path / "out.txt").read_text() == "keystore round trip"

    def test_the_sub_parsers_use_the_names_the_handlers_read(self):
        from openssl_encrypt.modules import crypt_cli_subparser

        for setup in (
            crypt_cli_subparser.setup_encrypt_parser,
            crypt_cli_subparser.setup_decrypt_parser,
        ):
            parser = argparse.ArgumentParser()
            setup(parser)
            for spelling in ("--keystore", "--keystore-path"):
                args = parser.parse_known_args(["-i", "f", spelling, "K", "--key-id", "abc"])[0]
                assert args.keystore == "K"
                assert args.key_id == "abc"
                assert not hasattr(args, "keystore_path")
        parser = argparse.ArgumentParser()
        crypt_cli_subparser.setup_encrypt_parser(parser)
        assert parser.parse_known_args(["-i", "f"])[0].dual_encrypt_key is False
        assert (
            parser.parse_known_args(["-i", "f", "--dual-encrypt-key"])[0].dual_encrypt_key is True
        )
        # the old form with a value is still accepted (and means the same)
        assert parser.parse_known_args(["-i", "f", "--dual-encrypt-key", "x"])[0].dual_encrypt_key


class TestDualCandidateCap:
    def test_only_the_newest_candidates_are_tried(self, tmp_path, capsys):
        cap = keystore_utils.MAX_DUAL_KEY_CANDIDATES
        path = tmp_path / "ks.pqc"
        keystore = _new_keystore(path)
        for index in range(cap + 2):
            _add(keystore, dual_encryption=True, file_password=f"other-password-{index}")
        keystore.save_keystore()
        keystore.close()
        args = argparse.Namespace(
            algorithm="ml-kem-768-hybrid",
            keystore=str(path),
            keystore_password=KS_PASSWORD,
            dual_encrypt_key=True,
            quiet=False,
            verbose=False,
        )
        attempts = []
        real_get_key = PQCKeystore.get_key

        def counting_get_key(self, *call_args, **call_kwargs):
            attempts.append(call_args)
            return real_get_key(self, *call_args, **call_kwargs)

        hash_config = {}
        with mock.patch.object(PQCKeystore, "get_key", counting_get_key):
            keypair, _private = keystore_utils.auto_generate_pqc_key(
                args, hash_config, format_version=3, file_password=FILE_PASSWORD
            )
        assert keypair is not None
        assert len(attempts) == cap
        assert len(_keys_on_disk(path)) == cap + 3  # a new key was added
        assert "--key-id" in capsys.readouterr().err


class TestKeystorePasswordIsAskedOnce:
    def test_a_typed_password_is_kept_for_the_helpers(self):
        from openssl_encrypt.modules import crypt_cli

        args = argparse.Namespace(keystore_password=None, keystore_password_file=None)
        crypt_cli._remember_keystore_password(args, "typed-once")
        with mock.patch.object(keystore_utils.getpass, "getpass", side_effect=AssertionError):
            assert keystore_utils.get_keystore_password(args) == "typed-once"

    def test_a_given_password_is_not_replaced(self):
        from openssl_encrypt.modules import crypt_cli

        args = argparse.Namespace(keystore_password="from-option")
        crypt_cli._remember_keystore_password(args, "other")
        crypt_cli._remember_keystore_password(args, None)
        assert args.keystore_password == "from-option"

    def test_both_encrypt_branches_remember_it(self):
        import inspect

        from openssl_encrypt.modules import crypt_cli

        source = inspect.getsource(crypt_cli)
        # the definition plus four call sites (two create branches, two encrypt branches)
        assert source.count("_remember_keystore_password(args, keystore_password)") == 5


class TestAbortReason:
    def test_a_refusal_prints_its_reason(self, capsys):
        from openssl_encrypt.modules import crypt_cli

        with pytest.raises(SystemExit) as exit_info:
            crypt_cli._abort_keystore_encrypt(keystore_utils.KeystoreRefusal("static reason"))
        assert exit_info.value.code == 1
        assert "Encryption aborted: static reason" in capsys.readouterr().err

    def test_any_other_keystore_error_gets_a_generic_message(self, capsys):
        from openssl_encrypt.modules import crypt_cli

        with pytest.raises(SystemExit):
            crypt_cli._abort_keystore_encrypt(KeystoreError("text from \x1b[31m somewhere"))
        shown = capsys.readouterr().err
        assert "somewhere" not in shown
        assert "the keystore key is not available" in shown

    def test_the_option_checks_raise_refusals(self):
        args = argparse.Namespace(algorithm="hqc-256-hybrid", keystore="k")
        with pytest.raises(keystore_utils.KeystoreRefusal) as info:
            keystore_utils.check_keystore_encrypt_options(args)
        assert "ml-kem" in info.value.reason


def _keyfile(tmp_path, document) -> str:
    path = tmp_path / "key.pqc"
    path.write_text(json.dumps(document))
    return str(path)


class TestKeyfileMessages:
    def test_a_missing_kdf_package_is_not_reported_as_a_wrong_password(self, tmp_path, capsys):
        from openssl_encrypt.modules import pqc_keyfile

        path = _keyfile(
            tmp_path,
            {
                "public_key": base64.b64encode(b"p" * 32).decode(),
                "private_key": base64.b64encode(b"n" * 12 + b"c" * 48).decode(),
                "key_encrypted": True,
                "key_salt": base64.b64encode(b"s" * 16).decode(),
                "key_kdf": pqc_keyfile.new_pqc_keyfile_kdf(),
            },
        )
        args = argparse.Namespace(pqc_keyfile=path, quiet=True, verbose=False)
        with mock.patch.object(keystore_utils.getpass, "getpass", return_value="pw"), mock.patch(
            "openssl_encrypt.modules.pqc_keyfile.derive_pqc_keyfile_key",
            side_effect=ImportError("No module named 'argon2'"),
        ):
            result = keystore_utils.get_pqc_key_for_decryption(args)
        assert result == (None, None, None)
        shown = capsys.readouterr().err
        assert "argon2-cffi" in shown
        assert "wrong password" not in shown

    def test_an_unencrypted_keyfile_is_used_with_a_warning(self, tmp_path, capsys):
        path = _keyfile(
            tmp_path,
            {
                "public_key": base64.b64encode(b"p" * 32).decode(),
                "private_key": base64.b64encode(b"k" * 64).decode(),
            },
        )
        args = argparse.Namespace(pqc_keyfile=path, quiet=False, verbose=False)
        keypair, private_key, key_id = keystore_utils.get_pqc_key_for_decryption(args)
        assert keypair == (b"p" * 32, b"k" * 64) and private_key == b"k" * 64 and key_id is None
        assert "WARNING: Using legacy unencrypted private key" in capsys.readouterr().err

    def test_the_command_line_readers_name_the_missing_package_too(self):
        from openssl_encrypt.modules import crypt_cli

        text = crypt_cli._keyfile_unwrap_failure_text(ImportError("No module named 'argon2'"))
        assert "argon2-cffi" in text and "Wrong password" not in text
        text = crypt_cli._keyfile_unwrap_failure_text(ValueError("bad \x1b[31m tag"))
        assert "Wrong password?" in text and "\x1b" not in text


class TestReviewFollowUps:
    """Findings of the security review of the keystore changes (gitlab#382)."""

    def _reset_warnings(self):
        keystore_cli._UNLOCKED_KEYSTORES_REPORTED.clear()

    def test_a_lock_file_of_another_user_is_not_trusted(self, tmp_path, capsys):
        self._reset_warnings()
        path = tmp_path / "ks.pqc"
        keystore = _new_keystore(path)
        key_id = _add(keystore)
        with mock.patch.object(keystore_cli.os, "geteuid", return_value=os.geteuid() + 1):
            for _attempt in range(2):
                with keystore_write_lock(str(path)) as held:
                    assert held is False
        keystore.save_keystore()
        err = capsys.readouterr().err
        assert err.count("belongs to another user") == 1  # once per lock file
        assert _keys_on_disk(path) == {key_id}

    def test_proceeding_without_a_lock_is_said_out_loud(self, tmp_path, capsys):
        self._reset_warnings()
        path = tmp_path / "ks.pqc"
        os.mkfifo(str(path) + ".lock")
        keystore = _new_keystore(path)
        _add(keystore)
        keystore.save_keystore()
        err = capsys.readouterr().err
        assert "Warning: the keystore lock file" in err
        assert "not a regular file" in err

    def _args(self, path):
        return argparse.Namespace(
            algorithm="ml-kem-768-hybrid",
            keystore=str(path),
            keystore_password=KS_PASSWORD,
            dual_encrypt_key=False,
            quiet=True,
            verbose=False,
            force_password=False,
        )

    def test_reusing_a_key_needs_no_lock(self, tmp_path):
        path = tmp_path / "ks.pqc"
        first = {}
        keystore_utils.auto_generate_pqc_key(self._args(path), first, format_version=3)
        keys = _keys_on_disk(path)
        assert len(keys) == 1

        @contextlib.contextmanager
        def busy(*_args, **_kwargs):
            raise KeystoreBusyError()
            yield  # pragma: no cover

        second = {}
        with mock.patch.object(keystore_cli, "keystore_write_lock", busy):
            keypair, _private = keystore_utils.auto_generate_pqc_key(
                self._args(path), second, format_version=3
            )
        assert keypair is not None
        assert second == first
        assert _keys_on_disk(path) == keys

    def test_adding_a_key_still_takes_the_lock(self, tmp_path):
        path = tmp_path / "ks.pqc"
        _new_keystore(path).close()

        @contextlib.contextmanager
        def busy(*_args, **_kwargs):
            raise KeystoreBusyError()
            yield  # pragma: no cover

        with mock.patch.object(keystore_cli, "keystore_write_lock", busy):
            with pytest.raises(KeystoreError):
                keystore_utils.auto_generate_pqc_key(self._args(path), {}, format_version=3)
        assert _keys_on_disk(path) == set()

    def test_a_key_added_meanwhile_is_found_under_the_lock(self, tmp_path):
        """No second key when another run added one between the two looks."""
        path = tmp_path / "ks.pqc"
        _new_keystore(path).close()
        real_lock = keystore_cli.keystore_write_lock
        added = {}

        @contextlib.contextmanager
        def lock_after_another_writer(*lock_args, **lock_kwargs):
            if not added:
                other = {}
                keystore_utils_args = self._args(path)
                with mock.patch.object(keystore_cli, "keystore_write_lock", real_lock):
                    keystore_utils.auto_generate_pqc_key(keystore_utils_args, other, 3)
                added.update(other)
            with real_lock(*lock_args, **lock_kwargs) as held:
                yield held

        mine = {}
        with mock.patch.object(keystore_cli, "keystore_write_lock", lock_after_another_writer):
            keystore_utils.auto_generate_pqc_key(self._args(path), mine, format_version=3)
        assert mine == added
        assert len(_keys_on_disk(path)) == 1

    def test_a_symlinked_keystore_stays_a_link_and_its_target_is_updated(self, tmp_path):
        real_dir = tmp_path / "real"
        real_dir.mkdir()
        target = real_dir / "ks.pqc"
        _new_keystore(target).close()
        link = tmp_path / "link.pqc"
        os.symlink(target, link)
        keystore = PQCKeystore(str(link))
        keystore.load_keystore(KS_PASSWORD)
        key_id = _add(keystore)
        keystore.save_keystore()
        keystore.close()
        assert os.path.islink(link)
        assert _keys_on_disk(target) == {key_id}
        assert _keys_on_disk(link) == {key_id}
        assert not [name for name in os.listdir(tmp_path) if name.endswith(".tmp")]

    def test_a_dangling_link_is_replaced_and_nothing_is_created_at_its_target(self, tmp_path):
        """Second review: a save must not create keystore, temp file or lock elsewhere."""
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        link = tmp_path / "ks.pqc"
        os.symlink(elsewhere / "planted.pqc", link)
        keystore = PQCKeystore(str(link))
        keystore.create_keystore(KS_PASSWORD)
        key_id = _add(keystore)
        keystore.save_keystore()
        keystore.close()
        assert os.listdir(elsewhere) == []
        assert not os.path.islink(link) and os.path.isfile(link)
        assert _keys_on_disk(link) == {key_id}
        with keystore_cli.keystore_write_lock(str(link)):
            pass
        assert os.listdir(elsewhere) == []
        assert os.path.exists(str(link) + ".lock")

    def test_somebody_elses_link_is_replaced_not_followed(self, tmp_path):
        real_dir = tmp_path / "theirs"
        real_dir.mkdir()
        target = real_dir / "ks.pqc"
        _new_keystore(target).close()
        os.unlink(str(target) + ".lock")  # left by the creation above
        before = target.read_bytes()
        link = tmp_path / "ks.pqc"
        os.symlink(target, link)
        real_lstat = os.lstat

        def foreign_link(path, *args, **kwargs):
            found = real_lstat(path, *args, **kwargs)
            if os.fspath(path) == str(link) and stat.S_ISLNK(found.st_mode):
                return os.stat_result(found[:4] + (found.st_uid + 1,) + found[5:])
            return found

        with mock.patch("os.lstat", side_effect=foreign_link):
            assert keystore_cli.keystore_write_target(str(link)) == str(link)
            keystore = PQCKeystore(str(link))
            keystore.load_keystore(KS_PASSWORD)  # opening follows the link as before
            key_id = _add(keystore)
            keystore.save_keystore()
            keystore.close()
        assert target.read_bytes() == before
        assert not os.path.islink(link)
        assert _keys_on_disk(link) == {key_id}
        assert not os.path.exists(str(target) + ".lock")

    def test_a_foreign_link_further_down_the_chain_is_not_followed(self, tmp_path):
        """Third review: the ownership rule holds for every hop, not only the first."""
        real_dir = tmp_path / "theirs"
        real_dir.mkdir()
        target = real_dir / "ks.pqc"
        _new_keystore(target).close()
        os.unlink(str(target) + ".lock")
        before = target.read_bytes()
        shared = tmp_path / "shared"
        shared.mkdir()
        second = shared / "hop.pqc"
        os.symlink(target, second)
        link = tmp_path / "ks.pqc"
        os.symlink(second, link)
        assert keystore_cli.keystore_write_target(str(link)) == str(target)
        real_lstat = os.lstat

        def foreign_second_hop(path, *args, **kwargs):
            found = real_lstat(path, *args, **kwargs)
            if os.fspath(path) == str(second) and stat.S_ISLNK(found.st_mode):
                return os.stat_result(found[:4] + (found.st_uid + 1,) + found[5:])
            return found

        with mock.patch("os.lstat", side_effect=foreign_second_hop):
            assert keystore_cli.keystore_write_target(str(link)) == str(link)
            keystore = PQCKeystore(str(link))
            keystore.load_keystore(KS_PASSWORD)
            key_id = _add(keystore)
            keystore.save_keystore()
            keystore.close()
        assert target.read_bytes() == before
        assert os.path.islink(second)
        assert not os.path.islink(link)
        assert _keys_on_disk(link) == {key_id}
        assert not os.path.exists(str(target) + ".lock")

    def test_a_loop_of_links_is_replaced(self, tmp_path):
        first, second = tmp_path / "a.pqc", tmp_path / "b.pqc"
        os.symlink(second, first)
        os.symlink(first, second)
        assert keystore_cli.keystore_write_target(str(first)) == str(first)

    def test_a_link_into_a_directory_that_cannot_be_written_is_replaced(self, tmp_path, capsys):
        """As on 1.4.9: such a keystore could be updated by replacing the link."""
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            pytest.skip("root can write everywhere")
        real_dir = tmp_path / "readonly"
        real_dir.mkdir()
        target = real_dir / "ks.pqc"
        _new_keystore(target).close()
        os.unlink(str(target) + ".lock")
        before = target.read_bytes()
        link = tmp_path / "ks.pqc"
        os.symlink(target, link)
        os.chmod(real_dir, 0o500)
        try:
            assert keystore_cli.keystore_write_target(str(link)) == str(link)
            keystore = PQCKeystore(str(link))
            keystore.load_keystore(KS_PASSWORD)
            key_id = _add(keystore)
            keystore.save_keystore()
            keystore.close()
        finally:
            os.chmod(real_dir, 0o700)
        assert "replaces the link itself" in capsys.readouterr().err
        assert target.read_bytes() == before
        assert not os.path.islink(link)
        assert _keys_on_disk(link) == {key_id}

    def test_one_resolution_for_lock_check_and_write(self, tmp_path):
        """A link re-pointed inside a locked operation does not move the write."""
        first_dir, second_dir = tmp_path / "first", tmp_path / "second"
        first_dir.mkdir()
        second_dir.mkdir()
        first, second = first_dir / "ks.pqc", second_dir / "ks.pqc"
        _new_keystore(first).close()
        _new_keystore(second).close()
        os.unlink(str(second) + ".lock")  # left by the creation above
        second_before = second.read_bytes()
        link = tmp_path / "ks.pqc"
        os.symlink(first, link)
        with keystore_cli.keystore_write_lock(str(link)):
            keystore = PQCKeystore(str(link))
            keystore.load_keystore(KS_PASSWORD)
            key_id = _add(keystore)
            os.unlink(link)
            os.symlink(second, link)
            assert keystore_cli.keystore_write_target(str(link)) == str(first)
            keystore.save_keystore()
            keystore.close()
        assert _keys_on_disk(first) == {key_id}
        assert second.read_bytes() == second_before
        assert os.path.exists(str(first) + ".lock")
        assert not os.path.exists(str(second) + ".lock")
        # outside the locked operation the link is resolved afresh
        assert keystore_cli.keystore_write_target(str(link)) == str(second)

    def test_a_plain_path_is_its_own_target(self, tmp_path):
        path = tmp_path / "ks.pqc"
        assert keystore_cli.keystore_write_target(str(path)) == os.path.realpath(path)
        _new_keystore(path).close()
        assert keystore_cli.keystore_write_target(str(path)) == os.path.realpath(path)

    def test_old_temporary_files_of_a_dead_save_are_removed(self, tmp_path):
        path = tmp_path / "ks.pqc"
        keystore = _new_keystore(path)
        old = time.time() - keystore_cli.STALE_KEYSTORE_TEMP_SECONDS - 60
        stale = tmp_path / ".ks.pqc.0123456789abcdef.tmp"
        legacy = tmp_path / "ks.pqc.tmp"
        fresh = tmp_path / ".ks.pqc.fedcba9876543210.tmp"
        other = tmp_path / ".ks.pqc.not-a-temp-name.tmp"
        linked = tmp_path / ".ks.pqc.aaaaaaaaaaaaaaaa.tmp"
        victim = tmp_path / "victim.txt"
        victim.write_text("keep me")
        for leftover in (stale, legacy, fresh, other):
            leftover.write_text("{}")
        os.symlink(victim, linked)
        for leftover in (stale, legacy, other):
            os.utime(leftover, (old, old))
        os.utime(victim, (old, old))
        _add(keystore)
        keystore.save_keystore()
        assert not stale.exists()
        assert not legacy.exists()
        assert fresh.exists()  # could belong to a writer that is still running
        assert other.exists()  # not a name this code creates
        assert os.path.islink(linked) and victim.read_text() == "keep me"

    def test_nothing_is_swept_without_the_lock(self, tmp_path):
        self._reset_warnings()
        path = tmp_path / "ks.pqc"
        keystore = _new_keystore(path)
        old = time.time() - keystore_cli.STALE_KEYSTORE_TEMP_SECONDS - 60
        stale = tmp_path / ".ks.pqc.0123456789abcdef.tmp"
        stale.write_text("{}")
        os.utime(stale, (old, old))
        with mock.patch.object(
            keystore_cli.fcntl, "flock", side_effect=OSError(errno.ENOLCK, "no locks")
        ):
            _add(keystore)
            keystore.save_keystore()
        assert stale.exists()

    def test_the_directory_is_synced_after_the_replace(self, tmp_path):
        path = tmp_path / "ks.pqc"
        keystore = _new_keystore(path)
        synced = []
        real_fsync = os.fsync

        def recording_fsync(fd):
            synced.append(stat.S_ISDIR(os.fstat(fd).st_mode))
            return real_fsync(fd)

        with mock.patch.object(keystore_cli.os, "fsync", recording_fsync):
            _add(keystore)
            keystore.save_keystore()
        assert synced == [False, True]

    def test_the_copy_of_a_file_key_is_made_under_the_lock(self, tmp_path):
        path = tmp_path / "ks.pqc"
        _new_keystore(path).close()
        taken = []
        real_lock = keystore_cli.keystore_write_lock

        @contextlib.contextmanager
        def recording_lock(lock_path, *lock_args, **lock_kwargs):
            taken.append(lock_path)
            with real_lock(lock_path, *lock_args, **lock_kwargs) as held:
                yield held

        metadata = {
            "format_version": 3,
            "dual_encryption": True,
            "pqc_private_key": base64.b64encode(os.urandom(64)).decode(),
            "pqc_public_key": base64.b64encode(os.urandom(32)).decode(),
            "algorithm": "ml-kem-768-hybrid",
        }
        with mock.patch.object(keystore_cli, "keystore_write_lock", recording_lock):
            keystore_utils.store_pqc_key_in_keystore(metadata, str(path), KS_PASSWORD, quiet=True)
        assert taken and taken[0] == str(path)

    def test_a_value_after_dual_encrypt_key_is_named_and_ignored(self, capsys):
        from openssl_encrypt.modules.crypt_cli import _normalise_dual_encrypt_key

        args = argparse.Namespace(dual_encrypt_key="my-key")
        _normalise_dual_encrypt_key(args)
        assert args.dual_encrypt_key is True
        err = capsys.readouterr().err
        assert "takes no value" in err and "my-key" not in err
        for value in (True, False, None):
            args = argparse.Namespace(dual_encrypt_key=value)
            _normalise_dual_encrypt_key(args)
            assert args.dual_encrypt_key is value
        assert capsys.readouterr().err == ""

    def test_the_abbreviated_keystore_password_option_is_ambiguous_by_design(self):
        """Pinned: `encrypt --keystore-pass` named --keystore-password up to
        1.4.9; with --keystore-password-file on the sub-command it is
        ambiguous and argparse refuses it instead of guessing."""
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "openssl_encrypt.cli",
                "encrypt",
                "-i",
                "in",
                "-o",
                "out",
                "--keystore-pass",
                "x",
            ],
            capture_output=True,
            text=True,
            timeout=120,
            cwd=REPO_ROOT,
            stdin=subprocess.DEVNULL,
        )
        assert result.returncode == 2
        assert "ambiguous option" in result.stderr
        assert "--keystore-password" in result.stderr
