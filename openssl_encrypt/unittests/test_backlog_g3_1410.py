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
import errno
import json
import os
import subprocess
import sys
import textwrap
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

        def replace_then_interrupt(source, target):
            real_replace(source, target)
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
