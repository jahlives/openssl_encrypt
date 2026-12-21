"""Keystore tool residuals (gitlab#404 items 2 and 3, gitlab#405 L3 / I1 / I10, gitlab#406).

* ``add-key`` generates a key pair and stores it (it only said "not implemented");
* ``list-keys --json`` writes the JSON document to stdout;
* linked directories on the way to a keystore follow the same ownership rule
  as a link in the last place;
* a keystore path that leads to something else than a regular file is refused;
* the changed-on-disk check goes by content, not by a timestamp;
* a keystore created while a key is copied from a file gets the new-password check;
* every key type a release could store passes the keystore schema, and a keystore
  that would not load again is not written (gitlab#406).
"""

import base64
import contextlib
import errno
import io
import json
import os
import re
import sys
from unittest import mock

import pytest

from openssl_encrypt.modules import keystore_cli, keystore_utils, keystore_wrapper
from openssl_encrypt.modules.crypt_errors import KeystoreCorruptedError, KeystoreError
from openssl_encrypt.modules.keystore_cli import PQCKeystore

# Per line: the 1.5 line refuses, the 1.4 line warns and continues.
ENFORCES = False
REFUSES_LINKED_DIRECTORY = False

STRONG = "Xk9#mQ2vLp7!wRz4tB"
WEAK = "abc"
KEY_PASSWORD = "Hq4$zT8nWc1@pLs6yD"
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _pqc_available() -> bool:
    try:
        from openssl_encrypt.modules.pqc import PQCipher

        PQCipher("ml-kem-768", quiet=True).generate_keypair()
        return True
    except Exception:  # noqa: BLE001 - any failure means "not available here"
        return False


needs_pqc = pytest.mark.skipif(not _pqc_available(), reason="ML-KEM not available")


def _main(*argv):
    """Run the keystore tool; returns (exit code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.object(sys, "argv", ["keystore", *argv]):
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = keystore_cli.main()
            except SystemExit as stop:
                code = stop.code
    return code, out.getvalue(), err.getvalue()


@pytest.fixture
def keystore_path(tmp_path):
    path = str(tmp_path / "keys.pqc")
    PQCKeystore(path).create_keystore(STRONG)
    return path


@pytest.fixture(autouse=True)
def _fresh_notes():
    for name in ("_UNTRUSTED_DIRECTORY_LINKS_REPORTED",):
        getattr(keystore_cli, name, set()).clear()
    yield


class TestAddKey:
    @needs_pqc
    def test_generates_and_stores_a_key(self, keystore_path):
        code, out, err = _main(
            "--keystore",
            keystore_path,
            "--keystore-password",
            STRONG,
            "add-key",
            "ml-kem-768",
            "--key-description",
            "rotation 2027",
            "--key-tags",
            "work, backup",
        )
        assert code == 0, err
        key_id = out.strip()
        assert UUID.match(key_id), out
        assert "not implemented" not in err

        keystore = PQCKeystore(keystore_path)
        keystore.load_keystore(STRONG)
        (entry,) = keystore.list_keys()
        assert entry["key_id"] == key_id
        assert entry["algorithm"] == "ml-kem-768"
        assert entry["description"] == "rotation 2027"
        assert entry["tags"] == ["work", "backup"]
        assert entry["use_master_password"] is True
        public_key, private_key = keystore.get_key(key_id)
        assert len(public_key) == 1184 and len(private_key) == 2400

        # the private key is nowhere in what the command printed
        for text in (out, err):
            assert base64.b64encode(bytes(private_key)).decode()[:40] not in text
            assert bytes(private_key).hex()[:40] not in text

    @needs_pqc
    def test_hybrid_spelling_names_the_same_key_type(self, keystore_path):
        code, out, err = _main(
            "--keystore",
            keystore_path,
            "--keystore-password",
            STRONG,
            "--quiet",
            "add-key",
            "ML-KEM-1024-hybrid",
        )
        assert code == 0, err
        keystore = PQCKeystore(keystore_path)
        keystore.load_keystore(STRONG)
        assert [k["algorithm"] for k in keystore.list_keys()] == ["ml-kem-1024"]

    @needs_pqc
    def test_second_key_for_one_algorithm(self, keystore_path):
        ids = []
        for _ in range(2):
            code, out, err = _main(
                "--keystore", keystore_path, "--keystore-password", STRONG, "add-key", "ml-kem-512"
            )
            assert code == 0, err
            ids.append(out.strip())
        assert ids[0] != ids[1]
        keystore = PQCKeystore(keystore_path)
        keystore.load_keystore(STRONG)
        assert sorted(k["key_id"] for k in keystore.list_keys()) == sorted(ids)

    def test_unknown_algorithm_is_a_usage_error(self, keystore_path):
        code, out, err = _main(
            "--keystore", keystore_path, "--keystore-password", STRONG, "add-key", "rot13"
        )
        assert code == 2
        assert out == ""

    def test_missing_keystore_is_not_created(self, tmp_path):
        path = str(tmp_path / "absent.pqc")
        code, out, err = _main(
            "--keystore", path, "--keystore-password", STRONG, "add-key", "ml-kem-768"
        )
        assert code == 1
        assert out == ""
        assert not os.path.exists(path)

    def test_wrong_password_adds_nothing(self, keystore_path):
        before = open(keystore_path, "rb").read()
        code, out, err = _main(
            "--keystore",
            keystore_path,
            "--keystore-password",
            STRONG + "x",
            "add-key",
            "ml-kem-768",
        )
        assert code == 1
        assert out == ""
        assert open(keystore_path, "rb").read() == before

    @pytest.mark.parametrize("option", ["--prompt-key-password", "--key-password-file"])
    def test_no_separate_key_password(self, keystore_path, tmp_path, option):
        """Nothing in the encrypt / decrypt commands could supply such a password."""
        before = open(keystore_path, "rb").read()
        extra = [option] if option == "--prompt-key-password" else [option, str(tmp_path / "pw")]
        code, out, err = _main(
            "--keystore",
            keystore_path,
            "--keystore-password",
            STRONG,
            "add-key",
            "ml-kem-768",
            *extra,
        )
        assert code == 2
        assert out == ""
        assert open(keystore_path, "rb").read() == before


class TestAddKeyArgumentLimits:
    """What the keystore format would refuse is a usage error, before any key exists."""

    @pytest.mark.parametrize(
        "extra",
        [
            ["--key-tags", "has space"],
            ["--key-tags", "ok,no/slash"],
            ["--key-tags", "t" * 33],
            ["--key-tags", ",".join(f"t{i}" for i in range(21))],
            ["--key-description", "d" * 257],
        ],
    )
    def test_refused_by_the_parser(self, keystore_path, extra):
        before = open(keystore_path, "rb").read()
        code, out, err = _main(
            "--keystore",
            keystore_path,
            "--keystore-password",
            STRONG,
            "add-key",
            "ml-kem-768",
            *extra,
        )
        assert code == 2
        assert out == ""
        assert open(keystore_path, "rb").read() == before

    @needs_pqc
    def test_limits_themselves_are_accepted(self, keystore_path):
        code, out, err = _main(
            "--keystore",
            keystore_path,
            "--keystore-password",
            STRONG,
            "--quiet",
            "add-key",
            "ml-kem-768",
            "--key-tags",
            ",".join(["t" * 32] + [f"t{i}" for i in range(19)]),
            "--key-description",
            "d" * 256,
        )
        assert code == 0, err


class TestStubsAndUnusableKeys:
    @pytest.mark.parametrize(
        "argv", [["import-key", "some.key"], ["export-key", "some-id", "out.key"]]
    )
    def test_unimplemented_commands_are_usage_errors(self, keystore_path, argv):
        before = open(keystore_path, "rb").read()
        code, out, err = _main("--keystore", keystore_path, "--keystore-password", STRONG, *argv)
        assert code == 2
        assert out == ""
        assert "not implemented" in err
        assert open(keystore_path, "rb").read() == before

    def test_separate_key_password_is_announced_as_unusable(self, keystore_path):
        key_id = keystore_cli.add_key_to_keystore(
            keystore_path, "ml-kem-768", b"P" * 64, b"S" * 64, STRONG, quiet=True
        )
        with mock.patch.object(keystore_cli.getpass, "getpass", return_value=KEY_PASSWORD):
            code, out, err = _main(
                "--keystore",
                keystore_path,
                "--keystore-password",
                STRONG,
                "change-key-password",
                key_id,
                "--convert-key-to-separate",
            )
        assert code == 0, err
        assert "Warning" in err and "--key-id" in err
        assert KEY_PASSWORD not in out + err
        keystore = PQCKeystore(keystore_path)
        keystore.load_keystore(STRONG)
        assert keystore.list_keys()[0]["use_master_password"] is False  # warned, not refused

    def test_no_warning_without_a_separate_password(self, keystore_path):
        key_id = keystore_cli.add_key_to_keystore(
            keystore_path, "ml-kem-768", b"P" * 64, b"S" * 64, STRONG, quiet=True
        )
        code, out, err = _main(
            "--keystore",
            keystore_path,
            "--keystore-password",
            STRONG,
            "change-key-password",
            key_id,
            "--convert-key-to-master",
        )
        assert code == 0, err
        assert "Warning" not in err


class TestListKeysJson:
    def test_empty_keystore_prints_a_json_list_on_stdout(self, keystore_path):
        code, out, err = _main(
            "--keystore", keystore_path, "--keystore-password", STRONG, "list-keys", "--json"
        )
        assert code == 0, err
        assert json.loads(out) == []

    def test_entries_are_on_stdout_without_key_material(self, keystore_path):
        keystore_cli.add_key_to_keystore(
            keystore_path, "ml-kem-768", b"P" * 64, b"S" * 64, STRONG, description="d"
        )
        code, out, err = _main(
            "--keystore", keystore_path, "--keystore-password", STRONG, "list-keys", "--json"
        )
        assert code == 0, err
        (entry,) = json.loads(out)
        assert entry["algorithm"] == "ml-kem-768"
        assert "private_key" not in entry and "public_key" not in entry and "salt" not in entry
        assert base64.b64encode(b"S" * 64).decode() not in out + err
        assert "{" not in err  # the document is not repeated on stderr


def _foreign(link_path):
    """Make the ownership rule treat one link as somebody else's."""
    real = keystore_cli._keystore_link_is_trusted

    def rule(path, found):
        if os.path.abspath(path) == os.path.abspath(str(link_path)):
            return False
        return real(path, found)

    return mock.patch.object(keystore_cli, "_keystore_link_is_trusted", rule)


class TestLinkedDirectories:
    def test_own_linked_directory_is_followed(self, tmp_path):
        real = tmp_path / "real"
        real.mkdir()
        (tmp_path / "via").symlink_to(real)
        given = str(tmp_path / "via" / "keys.pqc")
        PQCKeystore(given).create_keystore(STRONG)
        assert os.path.isfile(real / "keys.pqc")
        assert keystore_cli.keystore_write_target(given) == os.path.realpath(given)
        keystore = PQCKeystore(given)
        keystore.load_keystore(STRONG)
        keystore.save_keystore()

    def test_relative_and_dotdot_links_resolve_like_realpath(self, tmp_path):
        (tmp_path / "a" / "b").mkdir(parents=True)
        (tmp_path / "c").mkdir()
        (tmp_path / "a" / "b" / "up").symlink_to("../../c")
        (tmp_path / "c" / "again").symlink_to(tmp_path / "a")
        given = str(tmp_path / "a" / "b" / "up" / "again" / "b" / ".." / "keys.pqc")
        assert keystore_cli.keystore_write_target(given) == os.path.realpath(given)

    def test_directory_link_loop(self, tmp_path, capsys):
        (tmp_path / "x").symlink_to(tmp_path / "y")
        (tmp_path / "y").symlink_to(tmp_path / "x")
        given = str(tmp_path / "x" / "keys.pqc")
        if REFUSES_LINKED_DIRECTORY:
            with pytest.raises(KeystoreError):
                keystore_cli.keystore_write_target(given)
        else:
            keystore_cli.keystore_write_target(given)  # as 1.4.9: left to the write itself
            assert "Warning" in capsys.readouterr().err

    def test_foreign_directory_link_on_write(self, tmp_path, capsys):
        real = tmp_path / "real"
        real.mkdir()
        PQCKeystore(str(real / "keys.pqc")).create_keystore(STRONG)
        link = tmp_path / "via"
        link.symlink_to(real)
        given = str(link / "keys.pqc")
        before = (real / "keys.pqc").read_bytes()
        with _foreign(link):
            if REFUSES_LINKED_DIRECTORY:
                with pytest.raises(KeystoreError) as refusal:
                    keystore_cli.add_key_to_keystore(
                        given, "ml-kem-768", b"P" * 64, b"S" * 64, STRONG, quiet=True
                    )
                assert "via" in str(refusal.value)
                with pytest.raises(KeystoreError):
                    PQCKeystore(str(link / "new.pqc")).create_keystore(STRONG)
                assert (real / "keys.pqc").read_bytes() == before
                assert not (real / "new.pqc").exists()
                assert not (real / "new.pqc.lock").exists()
            else:
                # the maintenance line keeps writing where 1.4.9 wrote, and says so once
                key_id = keystore_cli.add_key_to_keystore(
                    given, "ml-kem-768", b"P" * 64, b"S" * 64, STRONG, quiet=True
                )
                PQCKeystore(str(link / "new.pqc")).create_keystore(STRONG)
                assert (real / "new.pqc").is_file()
                keystore = PQCKeystore(str(real / "keys.pqc"))
                keystore.load_keystore(STRONG)
                assert [k["key_id"] for k in keystore.list_keys()] == [key_id]
                err = capsys.readouterr().err
                assert err.count("Warning: the keystore path leads through the link") == 1
                assert keystore_cli.keystore_write_target(given) == str(real / "keys.pqc")

    def test_foreign_directory_link_on_read(self, tmp_path, capsys):
        real = tmp_path / "real"
        real.mkdir()
        PQCKeystore(str(real / "keys.pqc")).create_keystore(STRONG)
        link = tmp_path / "via"
        link.symlink_to(real)
        keystore = PQCKeystore(str(link / "keys.pqc"))
        with _foreign(link):
            if REFUSES_LINKED_DIRECTORY:
                with pytest.raises(KeystoreError):
                    keystore.load_keystore(STRONG)
                assert not keystore.keystore_data
            else:
                keystore.load_keystore(STRONG)
                assert keystore.list_keys() == []
                assert "Warning" in capsys.readouterr().err

    def test_foreign_directory_link_behind_a_keystore_link(self, tmp_path):
        """A user's own link whose target path crosses a foreign link: the link is replaced."""
        real = tmp_path / "real"
        real.mkdir()
        (tmp_path / "via").symlink_to(real)
        (real / "keys.pqc").write_text("{}")
        link = tmp_path / "mine.pqc"
        link.symlink_to(tmp_path / "via" / "keys.pqc")
        assert keystore_cli.keystore_write_target(str(link)) == str(real / "keys.pqc")
        with _foreign(tmp_path / "via"):
            assert keystore_cli.keystore_write_target(str(link)) == str(link)


class TestReadFollowsTheSameRule:
    """A load walks the whole chain a save walks: every link, in every place."""

    def _expect(self, keystore, capsys):
        if REFUSES_LINKED_DIRECTORY:
            with pytest.raises(KeystoreError) as refusal:
                keystore.load_keystore(STRONG)
            assert "link" in str(refusal.value)
            assert not keystore.keystore_data
        else:
            keystore.load_keystore(STRONG)
            assert keystore.list_keys() == []
            assert "Warning: the keystore path leads through the link" in capsys.readouterr().err

    def test_foreign_directory_link_behind_a_keystore_link(self, tmp_path, capsys):
        real = tmp_path / "real"
        real.mkdir()
        PQCKeystore(str(real / "keys.pqc")).create_keystore(STRONG)
        (tmp_path / "via").symlink_to(real)
        link = tmp_path / "mine.pqc"
        link.symlink_to(tmp_path / "via" / "keys.pqc")
        own = PQCKeystore(str(link))
        own.load_keystore(STRONG)  # all links are the user's own: read as ever
        with _foreign(tmp_path / "via"):
            self._expect(PQCKeystore(str(link)), capsys)

    def test_foreign_link_in_the_last_place(self, tmp_path, capsys):
        PQCKeystore(str(tmp_path / "keys.pqc")).create_keystore(STRONG)
        link = tmp_path / "theirs.pqc"
        link.symlink_to(tmp_path / "keys.pqc")
        with _foreign(link):
            self._expect(PQCKeystore(str(link)), capsys)

    def test_foreign_link_in_the_middle_of_a_chain(self, tmp_path, capsys):
        PQCKeystore(str(tmp_path / "keys.pqc")).create_keystore(STRONG)
        (tmp_path / "second.pqc").symlink_to(tmp_path / "keys.pqc")
        (tmp_path / "first.pqc").symlink_to("second.pqc")
        PQCKeystore(str(tmp_path / "first.pqc")).load_keystore(STRONG)
        with _foreign(tmp_path / "second.pqc"):
            self._expect(PQCKeystore(str(tmp_path / "first.pqc")), capsys)

    def test_link_loop_in_the_last_place(self, tmp_path):
        (tmp_path / "a.pqc").symlink_to("b.pqc")
        (tmp_path / "b.pqc").symlink_to("a.pqc")
        with pytest.raises(Exception):
            PQCKeystore(str(tmp_path / "a.pqc")).load_keystore(STRONG)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX only")
class TestLoadOpensARegularFileOnly:
    def test_fifo_is_not_waited_for(self, tmp_path):
        if not REFUSES_LINKED_DIRECTORY:
            pytest.skip("the maintenance line reads whatever 1.4.9 read")
        path = tmp_path / "keys.pqc"
        os.mkfifo(path)
        with pytest.raises(KeystoreError) as refusal:
            PQCKeystore(str(path)).load_keystore(STRONG)  # would block without a writer
        assert "regular file" in str(refusal.value)

    def test_directory(self, tmp_path):
        (tmp_path / "keys.pqc").mkdir()
        with pytest.raises(Exception) as refusal:
            PQCKeystore(str(tmp_path / "keys.pqc")).load_keystore(STRONG)
        if REFUSES_LINKED_DIRECTORY:
            assert "regular file" in str(refusal.value)

    def test_oversized_file_is_not_read_whole(self, tmp_path):
        import tracemalloc

        path = tmp_path / "keys.pqc"
        with open(path, "wb") as handle:
            handle.truncate(64 * 1024 * 1024)  # sparse
        assert keystore_cli.MAX_KEYSTORE_FILE_SIZE == 1024 * 1024
        tracemalloc.start()
        try:
            with pytest.raises(KeystoreCorruptedError):
                PQCKeystore(str(path)).load_keystore(STRONG)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        assert peak < 16 * 1024 * 1024  # never the 64 MiB of the file


@pytest.mark.skipif(not hasattr(os, "geteuid"), reason="descriptor-relative saves are POSIX only")
class TestSaveStaysInTheCheckedDirectory:
    def test_directory_swapped_after_the_lock_was_taken(self, tmp_path):
        """What was resolved under the lock is where the save lands (no second lookup)."""
        real, moved, other = tmp_path / "real", tmp_path / "moved", tmp_path / "other"
        real.mkdir()
        other.mkdir()
        path = str(real / "keys.pqc")
        PQCKeystore(path).create_keystore(STRONG)
        keystore = PQCKeystore(path)
        keystore.load_keystore(STRONG)
        keystore.add_key("ml-kem-768", b"P" * 64, b"S" * 64)
        with keystore_cli.keystore_write_lock(path):
            os.rename(real, moved)
            os.symlink(other, real)  # the name now leads somewhere else
            keystore.save_keystore()
        assert os.listdir(other) == []
        after = PQCKeystore(str(moved / "keys.pqc"))
        after.load_keystore(STRONG)
        assert len(after.list_keys()) == 1
        assert [n for n in os.listdir(moved) if n.endswith(".tmp")] == []

    def test_lock_file_is_beside_the_checked_file(self, tmp_path):
        real = tmp_path / "real"
        real.mkdir()
        path = str(real / "keys.pqc")
        PQCKeystore(path).create_keystore(STRONG)
        assert sorted(os.listdir(real)) == ["keys.pqc", "keys.pqc.lock"]

    def test_bytes_path(self, tmp_path):
        path = os.fsencode(str(tmp_path / "keys.pqc"))
        PQCKeystore(path).create_keystore(STRONG)
        keystore = PQCKeystore(path)
        keystore.load_keystore(STRONG)
        keystore.save_keystore()
        assert keystore_cli.keystore_write_target(path) == os.path.realpath(os.fsdecode(path))


class TestKeystoreFileSizeLimit:
    """The size limit is the validator's, on the decoded text, as in 1.4.9."""

    def test_crlf_keystore_just_over_a_mebibyte_of_bytes(self, keystore_path):
        keystore = PQCKeystore(keystore_path)
        keystore.load_keystore(STRONG)
        keystore.keystore_data["padding"] = [[1] * 1000 for _ in range(110)]
        keystore.save_keystore()
        raw = open(keystore_path, "rb").read()
        assert len(raw) < 1024 * 1024
        crlf = raw.replace(b"\n", b"\r\n")  # what a Windows text-mode save wrote
        assert len(crlf) > 1024 * 1024
        with open(keystore_path, "wb") as handle:
            handle.write(crlf)
        again = PQCKeystore(keystore_path)
        again.load_keystore(STRONG)
        assert len(again.keystore_data["padding"]) == 110
        again.save_keystore()

    def test_text_over_the_limit_is_refused(self, keystore_path):
        raw = open(keystore_path, "rb").read()
        with open(keystore_path, "wb") as handle:
            handle.write(raw + b" " * (1024 * 1024))
        with pytest.raises(KeystoreCorruptedError):
            PQCKeystore(keystore_path).load_keystore(STRONG)


@pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs POSIX permissions (not root)"
)
class TestDescriptorWalkDetails:
    def test_directory_that_can_be_passed_but_not_listed(self, tmp_path, capsys):
        """A 0711 parent (a home directory) is no reason to fall back to names."""
        parent = tmp_path / "home"
        (parent / "me").mkdir(parents=True)
        path = str(parent / "me" / "keys.pqc")
        PQCKeystore(path).create_keystore(STRONG)
        os.chmod(parent, 0o311)
        try:
            fd = keystore_cli._open_resolved_directory(str(parent / "me"))
            assert fd is not None
            os.close(fd)
            keystore = PQCKeystore(path)
            keystore.load_keystore(STRONG)
            keystore.save_keystore()
        finally:
            os.chmod(parent, 0o755)
        assert "opened by name" not in capsys.readouterr().err

    def test_keystore_directory_itself_not_listable(self, tmp_path):
        directory = tmp_path / "locked"
        directory.mkdir()
        path = str(directory / "keys.pqc")
        PQCKeystore(path).create_keystore(STRONG)
        os.chmod(directory, 0o300)
        try:
            keystore = PQCKeystore(path)
            keystore.load_keystore(STRONG)
            keystore.add_key("ml-kem-768", b"P" * 64, b"S" * 64)
            keystore.save_keystore()
        finally:
            os.chmod(directory, 0o755)
        again = PQCKeystore(path)
        again.load_keystore(STRONG)
        assert len(again.list_keys()) == 1

    def test_name_that_became_a_link_is_never_reopened_by_name(self, keystore_path):
        """ELOOP from the no-follow open: refused on both lines."""
        real_open = os.open
        name = os.path.basename(keystore_path)

        def racing(path, flags, mode=0o777, *, dir_fd=None):
            if path == name and dir_fd is not None and flags & os.O_NOFOLLOW:
                raise OSError(errno.ELOOP, "now a link")
            return real_open(path, flags, mode, dir_fd=dir_fd)

        with mock.patch.object(keystore_cli.os, "open", racing):
            with pytest.raises(KeystoreError) as refusal:
                PQCKeystore(keystore_path).load_keystore(STRONG)
        assert "changed while it was checked" in str(refusal.value)

    def test_other_open_errors(self, keystore_path):
        real_open = os.open
        name = os.path.basename(keystore_path)
        by_name = []

        def failing(path, flags, mode=0o777, *, dir_fd=None):
            if path == name and dir_fd is not None and flags & os.O_NOFOLLOW:
                raise PermissionError(errno.EACCES, "no")
            return real_open(path, flags, mode, dir_fd=dir_fd)

        keystore = PQCKeystore(keystore_path)
        with mock.patch.object(keystore_cli.os, "open", failing):
            if REFUSES_LINKED_DIRECTORY:
                with pytest.raises(PermissionError):
                    keystore.load_keystore(STRONG)
            else:
                keystore.load_keystore(STRONG)  # read by name, as 1.4.9 read it
                assert keystore.list_keys() == by_name

    def test_fallback_by_name_is_announced_once_and_still_checked(self, tmp_path, capsys):
        path = str(tmp_path / "keys.pqc")
        PQCKeystore(path).create_keystore(STRONG)
        (tmp_path / "theirs.pqc").symlink_to(path)
        os.mkfifo(tmp_path / "pipe.pqc")
        keystore_cli._BY_NAME_LOADS_REPORTED.clear()
        with mock.patch.object(keystore_cli, "_open_resolved_directory", lambda directory: None):
            PQCKeystore(path).load_keystore(STRONG)
            PQCKeystore(path).load_keystore(STRONG)
            err = capsys.readouterr().err
            assert err.count("opened by name") == 1
            if REFUSES_LINKED_DIRECTORY:
                with _foreign(tmp_path / "theirs.pqc"):
                    with pytest.raises(KeystoreError):
                        PQCKeystore(str(tmp_path / "theirs.pqc")).load_keystore(STRONG)
                with pytest.raises(KeystoreError):
                    PQCKeystore(str(tmp_path / "pipe.pqc")).load_keystore(STRONG)

    def test_change_behind_a_link_that_a_save_replaces(self, tmp_path):
        """The target of the save is the link itself: compare with the file that was read."""
        shared = tmp_path / "shared"
        shared.mkdir()
        real = shared / "keys.pqc"
        PQCKeystore(str(real)).create_keystore(STRONG)
        link = tmp_path / "mine.pqc"
        link.symlink_to(real)
        os.chmod(shared, 0o555)  # a save cannot write there: it replaces the link
        try:
            keystore = PQCKeystore(str(link))
            keystore.load_keystore(STRONG)
            assert keystore_cli.keystore_write_target(str(link)) == str(link)
            other = bytearray(real.read_bytes())
            other[-2] = ord(" ") if other[-2] != ord(" ") else ord("\n")
            with open(real, "r+b") as handle:  # another writer changed the file meanwhile
                handle.write(bytes(other))
            with pytest.raises(keystore_cli.KeystoreChangedError):
                keystore.save_keystore()
            assert os.path.islink(link)
            fresh = PQCKeystore(str(link))
            fresh.load_keystore(STRONG)
            fresh.save_keystore()  # unchanged since its load: the link is replaced
            assert not os.path.islink(link)
        finally:
            os.chmod(shared, 0o755)


class TestRefusalsSayWhy:
    """Outside the test suite error details are off; these refusals keep their text."""

    @pytest.fixture(autouse=True)
    def _details_off(self):
        from openssl_encrypt.modules import crypt_errors

        crypt_errors.set_error_details(False)
        yield
        crypt_errors.set_error_details(True)

    def test_path_refusals(self, tmp_path):
        (tmp_path / "dir").mkdir()
        with pytest.raises(KeystoreError) as refusal:
            keystore_cli.keystore_write_target(str(tmp_path / "dir"))
        assert "regular file" in str(refusal.value)
        assert "Debug info" not in str(refusal.value)
        (tmp_path / "via").symlink_to(tmp_path / "dir")
        with _foreign(tmp_path / "via"):
            if REFUSES_LINKED_DIRECTORY:
                with pytest.raises(KeystoreError) as refusal:
                    keystore_cli.keystore_write_target(str(tmp_path / "via" / "keys.pqc"))
                assert "via" in str(refusal.value) and "real path" in str(refusal.value)


class TestRegularFileOnly:
    def test_link_to_a_directory_is_refused(self, tmp_path):
        (tmp_path / "dir").mkdir()
        link = tmp_path / "keys.pqc"
        link.symlink_to(tmp_path / "dir")
        with pytest.raises(KeystoreError) as refusal:
            keystore_cli.keystore_write_target(str(link))
        assert "regular file" in str(refusal.value)
        assert os.path.islink(link)

    def test_directory_as_keystore_path_is_refused(self, tmp_path):
        (tmp_path / "dir").mkdir()
        with pytest.raises(KeystoreError) as refusal:
            keystore_cli.keystore_write_target(str(tmp_path / "dir"))
        assert "regular file" in str(refusal.value)

    def test_regular_file_and_missing_file_pass(self, tmp_path):
        path = tmp_path / "keys.pqc"
        assert keystore_cli.keystore_write_target(str(path)) == os.path.realpath(path)
        path.write_text("{}")
        assert keystore_cli.keystore_write_target(str(path)) == os.path.realpath(path)


class TestChangedOnDiskByContent:
    def test_timestamp_alone_does_not_refuse_a_save(self, keystore_path):
        keystore = PQCKeystore(keystore_path)
        keystore.load_keystore(STRONG)
        found = os.stat(keystore_path)
        os.utime(keystore_path, ns=(found.st_atime_ns, found.st_mtime_ns + 7_000_000_000))
        keystore.save_keystore()

    def test_same_size_same_timestamp_other_content_refuses(self, keystore_path):
        keystore = PQCKeystore(keystore_path)
        keystore.load_keystore(STRONG)
        found = os.stat(keystore_path)
        content = bytearray(open(keystore_path, "rb").read())
        content[-2] = ord(" ") if content[-2] != ord(" ") else ord("\n")
        with open(keystore_path, "r+b") as handle:  # same inode, same size
            handle.write(bytes(content))
        os.utime(keystore_path, ns=(found.st_atime_ns, found.st_mtime_ns))
        after = os.stat(keystore_path)
        assert (after.st_ino, after.st_size, after.st_mtime_ns) == (
            found.st_ino,
            found.st_size,
            found.st_mtime_ns,
        )
        with pytest.raises(keystore_cli.KeystoreChangedError):
            keystore.save_keystore()

    def test_two_saves_in_a_row(self, keystore_path):
        keystore = PQCKeystore(keystore_path)
        keystore.load_keystore(STRONG)
        keystore.save_keystore()
        keystore.save_keystore()
        other = PQCKeystore(keystore_path)
        other.load_keystore(STRONG)
        other.save_keystore()
        with pytest.raises(keystore_cli.KeystoreChangedError):
            keystore.save_keystore()


def _dual_metadata():
    return {
        "format_version": 5,
        "derivation_config": {"kdf_config": {"dual_encryption": True}},
        "encryption": {
            "algorithm": "ml-kem-768-hybrid",
            "pqc_public_key": base64.b64encode(b"P" * 64).decode(),
            "pqc_private_key": base64.b64encode(b"E" * 96).decode(),
        },
    }


class TestKeystoreCreatedForAKeyCopy:
    def test_weak_password_for_a_new_keystore(self, tmp_path, capsys):
        path = str(tmp_path / "copy.pqc")
        key_id = keystore_utils.store_pqc_key_in_keystore(_dual_metadata(), path, WEAK)
        err = capsys.readouterr().err
        assert WEAK not in err.replace("abcd", "")
        if ENFORCES:
            assert key_id is None
            assert not os.path.exists(path)
            assert "password policy" in err
        else:
            assert key_id is not None
            assert os.path.exists(path)
            assert "Warning" in err

    def test_forced_weak_password(self, tmp_path):
        path = str(tmp_path / "copy.pqc")
        key_id = keystore_utils.store_pqc_key_in_keystore(
            _dual_metadata(), path, WEAK, quiet=True, force_password=True
        )
        assert key_id is not None and os.path.exists(path)

    def test_strong_password_creates_the_keystore(self, tmp_path):
        path = str(tmp_path / "copy.pqc")
        assert keystore_utils.store_pqc_key_in_keystore(_dual_metadata(), path, STRONG, quiet=True)
        assert os.path.exists(path)

    def test_existing_keystore_with_a_weak_password_still_opens(self, tmp_path):
        """The check is for a NEW keystore only; an existing one is opened as before."""
        path = str(tmp_path / "old.pqc")
        PQCKeystore(path).create_keystore(WEAK)
        key_id = keystore_utils.store_pqc_key_in_keystore(_dual_metadata(), path, WEAK, quiet=True)
        assert key_id is not None


def _fake_encrypt_with_embedded_key(written):
    """Stand-in for the core: writes a file whose header carries an embedded key."""

    def fake(input_file, output_file, password, **kwargs):
        header = _dual_metadata()
        header["derivation_config"]["kdf_config"]["pqc_keystore_key_id"] = "wanted"
        content = base64.b64encode(json.dumps(header).encode()) + b":payload"
        with open(output_file, "wb") as handle:
            handle.write(content)
        written.append(content)
        return True

    return fake


class TestWrapperKeyCopy:
    """keystore_wrapper: the copy of an embedded key into the keystore (S3 / S4)."""

    def _run(self, tmp_path, stored, capsys, **extra):
        written, calls = [], []

        def store(*args, **kwargs):
            calls.append(kwargs)
            return stored

        output = str(tmp_path / "out.enc")
        with mock.patch.object(
            keystore_wrapper, "original_encrypt_file", _fake_encrypt_with_embedded_key(written)
        ), mock.patch.object(keystore_utils, "store_pqc_key_in_keystore", store):
            assert keystore_wrapper.encrypt_file_with_keystore(
                str(tmp_path / "in"),
                output,
                b"file password",
                hash_config={"sha256": 1, "pbkdf2_iterations": 1000},
                # gitlab#410: a KEM algorithm with a key ID and no key pair is
                # refused before anything is written (see the test below), so
                # the copy code is only a second line of defence. It is driven
                # here through a name the refusal does not know.
                algorithm="x-test-kem",
                keystore_file=str(tmp_path / "keys.pqc"),
                keystore_password=STRONG,
                key_id="wanted",
                dual_encryption=True,
                **extra,
            )
        return written[0], open(output, "rb").read(), calls, capsys.readouterr().err

    def test_kem_with_key_id_and_no_pair_is_refused_before_anything_is_written(self, tmp_path):
        from openssl_encrypt.modules.crypt_errors import UserFacingRefusal

        written, calls = [], []
        output = tmp_path / "out.enc"
        with mock.patch.object(
            keystore_wrapper, "original_encrypt_file", _fake_encrypt_with_embedded_key(written)
        ), mock.patch.object(
            keystore_utils, "store_pqc_key_in_keystore", lambda *a, **k: calls.append(k)
        ), pytest.raises(
            UserFacingRefusal
        ):
            keystore_wrapper.encrypt_file_with_keystore(
                str(tmp_path / "in"),
                str(output),
                b"file password",
                hash_config={"sha256": 1, "pbkdf2_iterations": 1000},
                algorithm="ml-kem-768-hybrid",
                keystore_file=str(tmp_path / "keys.pqc"),
                keystore_password=STRONG,
                key_id="wanted",
                dual_encryption=True,
            )
        assert written == [] and calls == []
        assert not output.exists()
        assert not (tmp_path / "keys.pqc").exists()

    def test_refused_copy_leaves_the_file_alone(self, tmp_path, capsys):
        written, on_disk, calls, err = self._run(tmp_path, None, capsys)
        assert len(calls) == 1
        assert on_disk == written  # the embedded key is still the only copy
        assert "Successfully" not in err
        assert "not copied" in err

    def test_successful_copy(self, tmp_path, capsys):
        written, on_disk, calls, err = self._run(tmp_path, "wanted", capsys)
        assert "Successfully stored PQC key in keystore" in err
        header = json.loads(base64.b64decode(on_disk.split(b":")[0]))
        if REFUSES_LINKED_DIRECTORY:  # the 1.5 line never rewrites the header
            assert on_disk == written
        else:  # the 1.4 line removes the embedded copy once the keystore has it
            assert "pqc_private_key" not in header["encryption"]

    def test_policy_and_override_reach_the_copy(self, tmp_path, capsys):
        marker = object()
        _w, _d, calls, _e = self._run(
            tmp_path, "wanted", capsys, force_password=True, keystore_policy_args=marker
        )
        assert calls[0]["force_password"] is True
        assert calls[0]["args"] is marker

    def test_policy_options_select_the_policy_of_the_copy(self, tmp_path):
        """A longer minimum length from the command line applies to the new keystore."""
        import argparse

        path = str(tmp_path / "copy.pqc")
        strict = argparse.Namespace(min_password_length=64)
        key_id = keystore_utils.store_pqc_key_in_keystore(
            _dual_metadata(), path, STRONG, quiet=True, args=strict
        )
        if ENFORCES:
            assert key_id is None and not os.path.exists(path)
        else:
            assert key_id is not None


class TestKeyIdPathKeepsTheReason:
    def test_own_text_of_path_and_unloadable_refusals(self):
        for error in (
            keystore_cli.KeystorePathError("the keystore path leads through the link 'x'"),
            keystore_cli.KeystoreUnloadableError(["rot13"]),
        ):
            refusal = keystore_utils._refusal_with_own_text(error)
            assert isinstance(refusal, keystore_utils.KeystoreRefusal)
            assert refusal.reason == str(error)
        assert keystore_utils._refusal_with_own_text(KeystoreError("secret detail")) is None
        assert keystore_utils._refusal_with_own_text(ValueError("x")) is None

    def test_key_id_through_a_foreign_link(self, tmp_path):
        if not REFUSES_LINKED_DIRECTORY:
            pytest.skip("the maintenance line warns and reads")
        import argparse

        real = tmp_path / "real"
        real.mkdir()
        PQCKeystore(str(real / "keys.pqc")).create_keystore(STRONG)
        (tmp_path / "via").symlink_to(real)
        args = argparse.Namespace(
            keystore=str(tmp_path / "via" / "keys.pqc"),
            keystore_password=STRONG,
            keystore_password_file=None,
            algorithm="ml-kem-768-hybrid",
            dual_encrypt_key=False,
            quiet=True,
        )
        with _foreign(tmp_path / "via"):
            with pytest.raises(keystore_utils.KeystoreRefusal) as refusal:
                keystore_utils.load_keystore_keypair_for_encryption(args, "some-id")
        assert "link" in refusal.value.reason
        assert "wrong keystore password" not in refusal.value.reason


# --- gitlab#406 -------------------------------------------------------------

#: Every key-type name a release could put into a keystore entry: what an
#: encryption stores (the --algorithm value without "-hybrid", in the ML-KEM
#: and the older kyber spelling), what a key copied from a file header is
#: stored as, and the spellings older schemas already listed.
PRODUCIBLE_KEY_TYPES = sorted(
    {
        spelling % size
        for size in (512, 768, 1024)
        for spelling in (
            "ml-kem-%d",
            "ML-KEM-%d",
            "kyber%d",
            "Kyber%d",
            "kyber-%d",
            "Kyber-%d",
            "ml-kem-%d-chacha20",
        )
    }
    | {name % level for level in (128, 192, 256) for name in ("hqc-%d", "HQC-%d")}
    | {name % level for level in (128, 192, 256) for name in ("cross-%d", "CROSS-%d")}
    | {name % level for level in (1, 3, 5) for name in ("mayo-%d", "MAYO-%d")}
)

#: A keystore exactly as the v1.4.9 release wrote it after one ML-KEM-512 key
#: was stored (dummy key bytes, password STRONG). No later load opened it.
KEYSTORE_FROM_1_4_9 = (
    "ewogICJ2ZXJzaW9uIjogMiwKICAiY3JlYXRlZCI6ICIyMDI2LTEyLTIxVDE0OjQxOjA3LjY1MDQzMSswMDowMFoi"
    "LAogICJsYXN0X21vZGlmaWVkIjogIjIwMjYtMTItMjFUMTQ6NDE6MDcuOTIwNTc0KzAwOjAwWiIsCiAgInNlY3Vy"
    "aXR5X2xldmVsIjogInN0YW5kYXJkIiwKICAiZW5jcnlwdGlvbiI6IHsKICAgICJzYWx0IjogInRtOFA3QkhxK0ZQ"
    "cGk4K2ZYYnBFTlE9PSIsCiAgICAicGJrZGYyX2l0ZXJhdGlvbnMiOiAxMDAwMDAsCiAgICAiYXJnb24yX3RpbWVf"
    "Y29zdCI6IDMsCiAgICAiYXJnb24yX21lbW9yeV9jb3N0IjogNjU1MzYsCiAgICAiYXJnb24yX3BhcmFsbGVsaXNt"
    "IjogNAogIH0sCiAgImtleXMiOiB7CiAgICAiYTRmMmIwZDktZWRlMi00YTRhLWFkN2UtOGU4M2I5Yjg4YTJjIjog"
    "ewogICAgICAiYWxnb3JpdGhtIjogIm1sLWtlbS01MTIiLAogICAgICAiY3JlYXRlZCI6ICIyMDI2LTEyLTIxVDE0"
    "OjQxOjA3LjkyMDUyNSswMDowMFoiLAogICAgICAiZGVzY3JpcHRpb24iOiAid3JpdHRlbiBieSAxLjQuOSIsCiAg"
    "ICAgICJ0YWdzIjogW10sCiAgICAgICJ1c2VfbWFzdGVyX3Bhc3N3b3JkIjogdHJ1ZSwKICAgICAgInB1YmxpY19r"
    "ZXkiOiAiVUZCUVVGQlFVRkJRVUZCUVVGQlFVRkJRVUZCUVVGQlFVRkJRVUZCUVVGQlFVRkJRVUZCUVVGQlFVRkJR"
    "VUZCUVVGQlFVRkJRVUZCUVVGQlFVRkJRVUE9PSIsCiAgICAgICJwcml2YXRlX2tleSI6ICJteUlLM29pbDJONW9N"
    "ZkxOYzlDdDZxU2hiNlRISGRIek9helRWdFZVenJVTkN5OEUwYXNTUlVYakQ5NVBOSUVpUDQ1WUZDZFpuNkhaWDBR"
    "MmhMOUYxLzF2WTJldFpIOVZFYkV5Z0h3QWVudkRjV3JvU1p3WHhWZDlocXM9IgogICAgfQogIH0sCiAgInRlc3Rf"
    "a2V5IjogInUrc08wc3JlYjJ6dDNiRURMSGF6eUh2QWd5QU9wSXBFMUhVazJKK04wb1pTMldJdkdWdEt2K1lSVm1B"
    "UmVmb1ZiZkJOcjJiajVCUUtPem9ZRXl0aCIsCiAgImludGVncml0eSI6IHsKICAgICJhbGciOiAiSE1BQy1TSEEy"
    "NTYiLAogICAgIm1hYyI6ICIvZVF2S1o4UGh2NEQvVmpxNTNhVGNBZFQ4YVlSbjBpamN6WE91SjlaeHBNPSIKICB9"
    "Cn0="
)


class TestStoredKeyTypesLoadAgain:
    """A key type the tool stores must pass the keystore schema on the next load.

    ML-KEM-512 did not: one ``encrypt --algorithm ml-kem-512-hybrid --keystore``
    left a keystore that no command could open any more.
    """

    @pytest.mark.parametrize("algorithm", PRODUCIBLE_KEY_TYPES)
    def test_keystore_with_this_key_type_loads(self, keystore_path, algorithm):
        key_id = keystore_cli.add_key_to_keystore(
            keystore_path, algorithm, b"P" * 64, b"S" * 64, STRONG, quiet=True
        )
        keystore = PQCKeystore(keystore_path)
        keystore.load_keystore(STRONG)
        assert [k["key_id"] for k in keystore.list_keys()] == [key_id]
        assert bytes(keystore.get_key(key_id)[1]) == b"S" * 64

    @pytest.mark.parametrize(
        "header_name", ["ml-kem-512-hybrid", "kyber512-hybrid", "hqc-192-hybrid", "mayo-3-hybrid"]
    )
    def test_key_copied_from_a_file_header(self, tmp_path, header_name):
        path = str(tmp_path / "copy.pqc")
        metadata = _dual_metadata()
        metadata["encryption"]["algorithm"] = header_name
        key_id = keystore_utils.store_pqc_key_in_keystore(metadata, path, STRONG, quiet=True)
        assert key_id is not None
        keystore = PQCKeystore(path)
        keystore.load_keystore(STRONG)
        assert keystore.list_keys()[0]["algorithm"] == header_name[: -len("-hybrid")]

    def test_keystore_written_by_1_4_9_with_an_ml_kem_512_key(self, tmp_path):
        path = tmp_path / "from-1.4.9.pqc"
        path.write_bytes(base64.b64decode(KEYSTORE_FROM_1_4_9))
        os.chmod(path, 0o600)
        keystore = PQCKeystore(str(path))
        keystore.load_keystore(STRONG)
        (entry,) = keystore.list_keys()
        assert entry["algorithm"] == "ml-kem-512"
        assert bytes(keystore.get_key(entry["key_id"])[1]) == b"S" * 64
        keystore.save_keystore()  # and it can be changed again
        again = PQCKeystore(str(path))
        again.load_keystore(STRONG)
        assert len(again.list_keys()) == 1


class TestNoUnloadableKeystoreIsWritten:
    def test_refusal_names_the_key_type_without_debug_mode(self, keystore_path):
        from openssl_encrypt.modules import crypt_errors

        crypt_errors.set_error_details(False)
        try:
            with pytest.raises(KeystoreError) as refusal:
                keystore_cli.add_key_to_keystore(
                    keystore_path, "rot13", b"P" * 64, b"S" * 64, STRONG, quiet=True
                )
        finally:
            crypt_errors.set_error_details(True)
        assert "rot13" in str(refusal.value)
        assert "Debug info" not in str(refusal.value)

    def test_unknown_key_type_is_not_saved(self, keystore_path):
        before = open(keystore_path, "rb").read()
        with pytest.raises(KeystoreError) as refusal:
            keystore_cli.add_key_to_keystore(
                keystore_path, "rot13", b"P" * 64, b"S" * 64, STRONG, quiet=True
            )
        assert "rot13" in str(refusal.value)
        assert open(keystore_path, "rb").read() == before
        leftovers = [n for n in os.listdir(os.path.dirname(keystore_path)) if n.endswith(".tmp")]
        assert leftovers == []
        keystore = PQCKeystore(keystore_path)
        keystore.load_keystore(STRONG)  # the file on disk still opens
        assert keystore.list_keys() == []

    def test_refusal_does_not_echo_key_material(self, keystore_path):
        keystore = PQCKeystore(keystore_path)
        keystore.load_keystore(STRONG)
        key_id = keystore.add_key("ml-kem-768", b"P" * 64, b"S" * 64)
        stored = keystore.keystore_data["keys"][key_id]["private_key"]
        keystore.keystore_data["keys"][key_id]["algorithm"] = "x" * 500 + "\x1b[31m"
        with pytest.raises(KeystoreError) as refusal:
            keystore.save_keystore()
        text = str(refusal.value)
        assert stored not in text
        assert "\x1b" not in text and len(text) < 600

    def test_oversized_keystore_is_not_saved(self, keystore_path):
        before = open(keystore_path, "rb").read()
        keystore = PQCKeystore(keystore_path)
        keystore.load_keystore(STRONG)
        keystore.keystore_data["padding"] = "A" * (1024 * 1024 + 1)
        with pytest.raises(KeystoreError):
            keystore.save_keystore()
        assert open(keystore_path, "rb").read() == before

    def test_cli_names_the_key_type(self, keystore_path, tmp_path):
        """The reason reaches the user of an encryption that would add such a key."""
        metadata = _dual_metadata()
        metadata["encryption"]["algorithm"] = "frodo-640-hybrid"
        before = open(keystore_path, "rb").read()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            key_id = keystore_utils.store_pqc_key_in_keystore(metadata, keystore_path, STRONG)
        assert key_id is None
        assert "frodo-640" in err.getvalue()
        assert open(keystore_path, "rb").read() == before
