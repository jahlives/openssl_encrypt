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
import io
import json
import os
import re
import sys
from unittest import mock

import pytest

from openssl_encrypt.modules import keystore_cli, keystore_utils
from openssl_encrypt.modules.crypt_errors import KeystoreError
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
