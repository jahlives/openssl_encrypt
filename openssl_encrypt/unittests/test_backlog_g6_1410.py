"""Regression tests for the residual batch G6 (gitlab#338 / #351 / #402 / #403)."""

import ast
import os
import subprocess
import sys

import pytest

from openssl_encrypt.modules import crypt_errors, password_policy
from openssl_encrypt.modules.crypt_errors import (
    DecryptionError,
    DecryptionRefusal,
    KeyDerivationError,
    KeyDerivationRefusal,
    RefusalError,
    UserFacingRefusal,
    ValidationError,
    secure_encrypt_error_handler,
)

PACKAGE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(PACKAGE)
ON_15_LINE = password_policy.CUSTOM_PASSWORD_LIST_MUST_LOAD
STRONG = "Xk9#mQ2$vLp7@wRz4!tN"


def _source(relative_path: str) -> str:
    with open(os.path.join(PACKAGE, relative_path), encoding="utf-8") as handle:
        return handle.read()


@pytest.fixture
def generic_errors():
    """Run with the error details switched off, as a user without --debug."""
    before = crypt_errors.error_details_enabled()
    crypt_errors.set_error_details(False)
    try:
        yield
    finally:
        crypt_errors.set_error_details(before)


def _cli(*arguments: str, **environment: str) -> subprocess.CompletedProcess:
    env = dict(os.environ, SKIP_LIBOQS_CHECK="1", **environment)
    return subprocess.run(
        [sys.executable, "-m", "openssl_encrypt.crypt", *arguments],
        capture_output=True,
        text=True,
        timeout=300,
        cwd=REPO_ROOT,
        env=env,
    )


class TestImportNeverPromptsOrBuilds:
    """gitlab#338: importing the package only reports missing libraries."""

    def test_no_prompt_and_no_build_in_the_package_init(self) -> None:
        tree = ast.parse(_source("__init__.py"))
        names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
        imported = {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, (ast.Import, ast.ImportFrom))
            for alias in node.names
        }
        assert "input" not in names
        assert "subprocess" not in imported

    def test_dead_metadata_downgrade_helper_is_gone(self) -> None:
        from openssl_encrypt.modules import crypt_core

        assert not hasattr(crypt_core, "convert_metadata_v4_to_v3")

    @pytest.mark.skipif(not ON_15_LINE, reason="the 1.4 line still ships setup_whirlpool")
    def test_post_install_does_not_import_a_removed_module(self) -> None:
        assert "setup_whirlpool" not in _source("post_install.py")


class TestRefusalReasonsReachTheUser:
    """gitlab#403: a refused request says why without --debug."""

    def test_a_user_facing_refusal_keeps_its_text(self, generic_errors) -> None:
        @secure_encrypt_error_handler
        def refuse():
            raise UserFacingRefusal("Refusing to encrypt with this: reason")

        with pytest.raises(RefusalError) as caught:
            refuse()
        assert str(caught.value) == "Refusing to encrypt with this: reason"
        assert isinstance(caught.value, ValidationError)

    def test_any_other_value_error_stays_generic(self, generic_errors) -> None:
        @secure_encrypt_error_handler
        def fail():
            raise ValueError("internal detail 0x1234")

        with pytest.raises(ValidationError) as caught:
            fail()
        assert "internal detail" not in str(caught.value)
        assert not isinstance(caught.value, RefusalError)

    def test_refusals_before_any_secret_is_tested_keep_their_text(self, generic_errors) -> None:
        assert str(KeyDerivationRefusal("RandomX KDF is enabled but unavailable")) == (
            "RandomX KDF is enabled but unavailable"
        )
        assert str(DecryptionRefusal("Refusing to decrypt: reason")) == (
            "Refusing to decrypt: reason"
        )
        assert isinstance(KeyDerivationRefusal("x"), KeyDerivationError)
        assert isinstance(DecryptionRefusal("x"), DecryptionError)

    def test_ordinary_failures_stay_generic(self, generic_errors) -> None:
        assert "secret detail" not in str(KeyDerivationError("secret detail"))
        assert "secret detail" not in str(DecryptionError("secret detail"))

    def test_the_header_only_refusals_use_the_visible_classes(self) -> None:
        core = _source("modules/crypt_core.py")
        for opening in (
            'raise KeyDerivationRefusal(\n                            "This file records its remote pepper',
            'raise DecryptionRefusal(\n            "Refusing to decrypt: the file embeds an unencrypted',
        ):
            assert opening in core, opening
        assert 'raise ValueError(\n            f"Refusing to encrypt' not in core
        assert 'raise ValueError(\n                f"Refusing to encrypt' not in core
        # no API parameter is advertised as if it were a command-line switch
        assert "or pass allow_unencrypted_pqc_key=True" not in core.replace("\n", " ")

    @staticmethod
    def _randomx_config(decrypting: bool) -> dict:
        config = {
            "sha256": 0,
            "pbkdf2_iterations": 0,
            "randomx": {"enabled": True, "rounds": 1, "mode": "light", "height": 1, "hash_len": 32},
        }
        if decrypting:
            config["_is_from_decryption_metadata"] = True
        return config

    def test_missing_randomx_is_named_when_encrypting(self, generic_errors, monkeypatch) -> None:
        from openssl_encrypt.modules import crypt_core

        def unavailable(*args, **kwargs):
            raise ImportError("no RandomX library")

        monkeypatch.setattr(crypt_core, "compute_kdf_independent", unavailable)
        with pytest.raises(KeyDerivationRefusal) as caught:
            crypt_core.generate_key_independent_xor(
                b"password", bytes(16), self._randomx_config(False), quiet=True
            )
        assert "RandomX KDF is enabled but unavailable" in str(caught.value)

    def test_missing_randomx_stays_generic_when_decrypting(
        self, generic_errors, monkeypatch
    ) -> None:
        """gitlab#341: on decrypt a missing KDF dependency ends like any other failure."""
        from openssl_encrypt.modules import crypt_core

        def unavailable(*args, **kwargs):
            raise ImportError("no RandomX library")

        monkeypatch.setattr(crypt_core, "compute_kdf_independent", unavailable)
        with pytest.raises(KeyDerivationError) as caught:
            crypt_core.generate_key_independent_xor(
                b"password", bytes(16), self._randomx_config(True), quiet=True
            )
        assert not isinstance(caught.value, KeyDerivationRefusal)
        assert not crypt_errors.is_refusal(caught.value)
        assert "RandomX" not in str(caught.value)

    def test_missing_argon2_for_the_pepper_wrap_by_direction(
        self, generic_errors, monkeypatch
    ) -> None:
        from openssl_encrypt.modules import crypt_core

        blob = bytes(crypt_core._wrap_remote_pepper(b"password", b"p" * 32, "name"))
        monkeypatch.setattr(crypt_core, "ARGON2_AVAILABLE", False)
        with pytest.raises(KeyDerivationRefusal) as sealing:
            crypt_core._wrap_remote_pepper(b"password", b"p" * 32, "name")
        assert "Argon2 is required" in str(sealing.value)
        with pytest.raises(KeyDerivationError) as opening:
            crypt_core._unwrap_remote_pepper(b"password", blob, "name")
        assert not isinstance(opening.value, KeyDerivationRefusal)
        assert "Argon2" not in str(opening.value)
        # second review: encryption opens the blob too, and names the reason
        with pytest.raises(KeyDerivationRefusal) as encrypting:
            crypt_core._unwrap_remote_pepper(b"password", blob, "name", decrypting=False)
        assert "Argon2 is required" in str(encrypting.value)
        core_source = ast.unparse(
            next(
                node
                for node in ast.parse(open(crypt_core.__file__, encoding="utf-8").read()).body
                if isinstance(node, ast.FunctionDef) and node.name == "encrypt_file"
            )
        )
        assert "decrypting=False" in core_source

    def test_a_refused_rekey_keeps_its_reason(self, generic_errors, tmp_path) -> None:
        from openssl_encrypt.modules import crypt_core

        assert str(crypt_errors.RekeyRefusal("Refusing to rekey: reason")) == (
            "Refusing to rekey: reason"
        )
        assert "reason" not in str(crypt_errors.RekeyError("Refusing to rekey: reason"))
        source = tmp_path / "plain.txt"
        source.write_text("content")
        encrypted = tmp_path / "file.enc"
        crypt_core.encrypt_file(
            input_file=str(source),
            output_file=str(encrypted),
            password=STRONG.encode(),
            hash_config={"sha256": 10, "pbkdf2_iterations": 1000},
            quiet=True,
        )
        target = tmp_path / "rekeyed.enc"
        with pytest.raises(crypt_errors.RekeyRefusal) as caught:
            crypt_core.rekey_file(
                str(encrypted),
                str(target),
                STRONG.encode(),
                (STRONG + "2").encode(),
                quiet=True,
                hash_config={"sha384": 10, "sha256": 10, "pbkdf2_iterations": 1000},
            )
        assert "Refusing to rekey" in str(caught.value)
        assert "sha384" in str(caught.value)
        assert crypt_errors.is_refusal(caught.value)
        assert not target.exists()

    def test_quiet_does_not_silence_a_refusal(self, tmp_path) -> None:
        source = tmp_path / "plain.txt"
        source.write_text("content")
        result = _cli(
            "encrypt",
            "-i",
            str(source),
            "-o",
            str(tmp_path / "out.enc"),
            "--force-password",
            "--sha384-rounds",
            "10",
            "--quiet",
            CRYPT_PASSWORD=STRONG,
        )
        assert result.returncode != 0
        assert "Refusing to encrypt with sha384 rounds" in result.stderr
        assert "Debug info" not in result.stderr
        assert not (tmp_path / "out.enc").exists()

    def test_encrypt_names_the_stage_that_is_never_run(self, tmp_path) -> None:
        source = tmp_path / "plain.txt"
        source.write_text("content")
        result = _cli(
            "encrypt",
            "-i",
            str(source),
            "-o",
            str(tmp_path / "out.enc"),
            "--force-password",
            "--sha384-rounds",
            "10",
            CRYPT_PASSWORD=STRONG,
        )
        assert "Refusing to encrypt with sha384 rounds" in result.stderr
        assert not (tmp_path / "out.enc").exists()

    def test_content_that_failed_its_hash_check_is_released(self, tmp_path, monkeypatch) -> None:
        """A legacy file (it records a content hash) whose hash does not match:
        integrity error, no output, and no mutable buffer keeps the content."""
        from openssl_encrypt.modules import crypt_core

        vector = os.path.join(
            PACKAGE, "unittests", "testfiles", "v5", "test1_fp100_aesgcm_default.txt"
        )
        good = tmp_path / "good.out"
        crypt_core.decrypt_file(
            input_file=vector, output_file=str(good), password=b"1234", quiet=True
        )
        content = good.read_bytes()
        assert content

        wiped = []
        real_wipe = crypt_core.secure_memzero

        def recording_wipe(buffer, *args, **kwargs):
            held_content = isinstance(buffer, (bytearray, memoryview)) and bytes(buffer) == content
            result = real_wipe(buffer, *args, **kwargs)
            if held_content:
                wiped.append(bytes(buffer))
            return result

        monkeypatch.setattr(crypt_core, "secure_memzero", recording_wipe)
        monkeypatch.setattr(crypt_core, "calculate_hash", lambda data: "0" * 64)
        bad = tmp_path / "bad.out"
        with pytest.raises(crypt_errors.AuthenticationError):
            crypt_core.decrypt_file(
                input_file=vector, output_file=str(bad), password=b"1234", quiet=True
            )
        assert not bad.exists()
        for after in wiped:
            assert after.strip(b"\x00") == b""


class TestCustomPasswordList:
    """gitlab#351: the custom common-password list is bounded user input."""

    def test_a_listed_password_is_found(self, tmp_path) -> None:
        words = tmp_path / "words.txt"
        words.write_bytes(b"zebra-crossing-77\nshort\n")
        checker = password_policy.CommonPasswordChecker(str(words))
        assert checker.is_common_password("zebra-crossing-77")

    def test_a_line_that_is_no_text_is_skipped_not_repaired(self, tmp_path) -> None:
        words = tmp_path / "words.txt"
        words.write_bytes(b"caf\xe9-password\nreal-entry-123\n")
        checker = password_policy.CommonPasswordChecker(str(words))
        # errors="ignore" used to store "caf-password", an entry the list does not hold
        assert not checker.is_common_password("caf-password")
        assert checker.is_common_password("real-entry-123")

    def test_a_list_over_the_bound_is_not_loaded(self, tmp_path, monkeypatch, capsys) -> None:
        words = tmp_path / "words.txt"
        words.write_bytes(b"listed-entry-1\n" * 64)
        monkeypatch.setattr(password_policy, "MAX_PASSWORD_LIST_BYTES", 100)
        checker = password_policy.CommonPasswordChecker.__new__(
            password_policy.CommonPasswordChecker
        )
        checker.password_hashes = set()
        assert checker._load_password_list(str(words)) is False
        assert checker.password_hashes == set()
        assert "larger than 100 bytes" in capsys.readouterr().err

    def test_the_path_is_escaped_in_the_message(self, tmp_path, capsys) -> None:
        missing = str(tmp_path / "no\x1b[31mlist.txt")
        checker = password_policy.CommonPasswordChecker.__new__(
            password_policy.CommonPasswordChecker
        )
        checker.password_hashes = set()
        assert checker._load_password_list(missing) is False
        assert "\x1b" not in capsys.readouterr().err

    def test_a_missing_custom_list_is_not_replaced_without_a_word(self, tmp_path, capsys) -> None:
        missing = str(tmp_path / "absent.txt")
        if ON_15_LINE:
            with pytest.raises(ValidationError):
                password_policy.CommonPasswordChecker(missing)
            assert "cannot be used" in capsys.readouterr().err
        else:
            checker = password_policy.CommonPasswordChecker(missing)
            assert checker.loaded_at_least_one
            assert "is not used" in capsys.readouterr().err

    def test_a_directory_is_no_list(self, tmp_path) -> None:
        checker = password_policy.CommonPasswordChecker.__new__(
            password_policy.CommonPasswordChecker
        )
        checker.password_hashes = set()
        assert checker._load_password_list(str(tmp_path)) is False


class TestLoosenedPolicyIsNamed:
    """gitlab#351: an override that weakens the selected level is said."""

    def test_a_lower_minimum_is_recorded_and_printed(self, capsys) -> None:
        password_policy._NOTES_PRINTED.clear()
        policy = password_policy.PasswordPolicy(policy_level="paranoid", min_length=1)
        assert policy.loosened == ["minimum length 1 instead of 16"]
        assert "weaker than its level 'paranoid'" in capsys.readouterr().err

    def test_a_stricter_override_is_not_a_loosening(self, capsys) -> None:
        password_policy._NOTES_PRINTED.clear()
        policy = password_policy.PasswordPolicy(policy_level="standard", min_length=40)
        assert policy.loosened == []
        assert "weaker" not in capsys.readouterr().err

    def test_switching_the_common_check_off_is_named(self) -> None:
        policy = password_policy.PasswordPolicy(
            policy_level="standard", check_common_passwords=False
        )
        assert policy.loosened == ["common-password check switched off"]

    def test_a_list_without_a_check_is_named(self, tmp_path, capsys) -> None:
        password_policy._NOTES_PRINTED.clear()
        words = tmp_path / "words.txt"
        words.write_text("listed-entry-1\n")
        password_policy.PasswordPolicy(policy_level="minimal", common_passwords_path=str(words))
        assert "custom common-password list is not used" in capsys.readouterr().err


@pytest.mark.skipif(not ON_15_LINE, reason="1.5 line only")
class TestLine15Only:
    def test_derive_password_refuses_policy_options_it_never_applied(self) -> None:
        result = _cli(
            "derive-password",
            "--password-policy",
            "paranoid",
            "--enable-argon2",
            CRYPT_PASSWORD=STRONG,
        )
        assert result.returncode == 1
        assert "derive-password applies no password policy" in result.stderr
        assert "--password-policy" in result.stderr
        assert result.stdout == ""

    def test_main_with_args_has_no_local_import_of_sys(self) -> None:
        tree = ast.parse(_source("modules/crypt_cli.py"))
        function = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "main_with_args"
        )
        local_imports = [
            node.lineno
            for node in ast.walk(function)
            if isinstance(node, ast.Import) and any(alias.name == "sys" for alias in node.names)
        ]
        assert local_imports == []

    def test_a_share_file_that_is_no_text_is_a_share_error(self, tmp_path) -> None:
        from openssl_encrypt.modules.secret_sharing import SecretSharingError, Share

        path = tmp_path / "share.json"
        path.write_bytes(b"\xff\xfe\x00binary")
        with pytest.raises(SecretSharingError) as caught:
            Share.from_file(str(path))
        assert "not UTF-8" in str(caught.value)

    def test_help_labels_hqc_hybrids_as_read_only(self) -> None:
        subparser = _source("modules/crypt_cli_subparser.py")
        for level in (128, 192, 256):
            assert (
                f'"HQC-{level} hybrid mode (historical files only: encrypting is refused)"'
                in subparser
            )


# Written by release 1.4.9 with PYTEST_CURRENT_TEST set (its test-mode writer
# stored a 16-byte nonce for these ciphers; decryption uses the first 12).
# Password: the STRONG constant above. Plaintext: NONCE16_PLAINTEXT.
NONCE16_PLAINTEXT = b"sixteen-byte nonce vector\n"
NONCE16_FILES = {
    "aes-gcm": (
        "eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7"
        "InNhbHQiOiAieDYrcWorSndnajdjdElyNk1ZVnlZdz09IiwgImhhc2hfY29uZmlnIjogeyJzaGE1MTIiOiB7InJv"
        "dW5kcyI6IDB9LCAic2hhMjU2IjogeyJyb3VuZHMiOiAxMDAwfSwgInNoYTNfMjU2IjogeyJyb3VuZHMiOiAwfSwg"
        "InNoYTNfNTEyIjogeyJyb3VuZHMiOiAxMDAwMH0sICJibGFrZTJiIjogeyJyb3VuZHMiOiAwfSwgInNoYWtlMjU2"
        "IjogeyJyb3VuZHMiOiAwfSwgIndoaXJscG9vbCI6IHsicm91bmRzIjogMH19LCAia2RmX2NvbmZpZyI6IHsicGJr"
        "ZGYyIjogeyJyb3VuZHMiOiAxMDAwMH0sICJzY3J5cHQiOiB7ImVuYWJsZWQiOiBmYWxzZSwgIm4iOiAxMjgsICJy"
        "IjogOCwgInAiOiAxLCAicm91bmRzIjogMTAwMH0sICJhcmdvbjIiOiB7ImVuYWJsZWQiOiBmYWxzZSwgInRpbWVf"
        "Y29zdCI6IDIsICJtZW1vcnlfY29zdCI6IDY1NTM2LCAicGFyYWxsZWxpc20iOiA0LCAiaGFzaF9sZW4iOiAzMiwg"
        "InR5cGUiOiAyLCAicm91bmRzIjogMTB9fX0sICJoYXNoZXMiOiB7fSwgImVuY3J5cHRpb24iOiB7ImFsZ29yaXRo"
        "bSI6ICJhZXMtZ2NtIiwgImVuY3J5cHRpb25fZGF0YSI6ICJhZXMtZ2NtIn0sICJhZWFkX2JpbmRpbmciOiB0cnVl"
        "LCAieG9yX21vZGUiOiAiaW5kZXBlbmRlbnQiLCAiZW5jcnlwdGVkX2F0IjogIjIwMjYtMTItMjFUMDk6MjE6MDJa"
        "In0=:STOcbzEjDNdsJ62jBc/Z0TiwNZR4hC4GkovfWpeQHgnsT0/dZG3+do6ueurvGhQXpqn8qq1aOpElYw=="
    ),
    "chacha20-poly1305": (
        "eyJmb3JtYXRfdmVyc2lvbiI6IDE0LCAibW9kZSI6ICJzeW1tZXRyaWMiLCAiZGVyaXZhdGlvbl9jb25maWciOiB7"
        "InNhbHQiOiAiOFVnaGgvQzhhUlV1WHU0bzR4SHFRZz09IiwgImhhc2hfY29uZmlnIjogeyJzaGE1MTIiOiB7InJv"
        "dW5kcyI6IDB9LCAic2hhMjU2IjogeyJyb3VuZHMiOiAxMDAwfSwgInNoYTNfMjU2IjogeyJyb3VuZHMiOiAwfSwg"
        "InNoYTNfNTEyIjogeyJyb3VuZHMiOiAxMDAwMH0sICJibGFrZTJiIjogeyJyb3VuZHMiOiAwfSwgInNoYWtlMjU2"
        "IjogeyJyb3VuZHMiOiAwfSwgIndoaXJscG9vbCI6IHsicm91bmRzIjogMH19LCAia2RmX2NvbmZpZyI6IHsicGJr"
        "ZGYyIjogeyJyb3VuZHMiOiAxMDAwMH0sICJzY3J5cHQiOiB7ImVuYWJsZWQiOiBmYWxzZSwgIm4iOiAxMjgsICJy"
        "IjogOCwgInAiOiAxLCAicm91bmRzIjogMTAwMH0sICJhcmdvbjIiOiB7ImVuYWJsZWQiOiBmYWxzZSwgInRpbWVf"
        "Y29zdCI6IDIsICJtZW1vcnlfY29zdCI6IDY1NTM2LCAicGFyYWxsZWxpc20iOiA0LCAiaGFzaF9sZW4iOiAzMiwg"
        "InR5cGUiOiAyLCAicm91bmRzIjogMTB9fX0sICJoYXNoZXMiOiB7fSwgImVuY3J5cHRpb24iOiB7ImFsZ29yaXRo"
        "bSI6ICJjaGFjaGEyMC1wb2x5MTMwNSIsICJlbmNyeXB0aW9uX2RhdGEiOiAiY2hhY2hhMjAtcG9seTEzMDUifSwg"
        "ImFlYWRfYmluZGluZyI6IHRydWUsICJ4b3JfbW9kZSI6ICJpbmRlcGVuZGVudCIsICJlbmNyeXB0ZWRfYXQiOiAi"
        "MjAyNi0xMi0yMVQwOToyMTowN1oifQ==:o5ORJx6WkX93dxauKDfYdFdrBCPfQqqO2dO+cNoA5Bnth1jGsLhkvNw"
        "HNFiDbm/2EmECFX3S5lB8DQ=="
    ),
}


class TestSixteenByteStoredNonceStillDecrypts:
    """gitlab#403: files written under pytest by releases up to 1.4.9."""

    @pytest.mark.parametrize("algorithm", sorted(NONCE16_FILES))
    def test_file_with_a_sixteen_byte_stored_nonce_decrypts(self, algorithm, tmp_path) -> None:
        import base64

        text = NONCE16_FILES[algorithm]
        body = base64.b64decode(text.split(":", 1)[1])
        # 26 bytes of content + 16 bytes of tag + a 16-byte stored nonce
        assert len(body) == len(NONCE16_PLAINTEXT) + 16 + 16
        source = tmp_path / "vector.enc"
        source.write_text(text)
        target = tmp_path / "vector.txt"
        result = _cli(
            "decrypt", "-i", str(source), "-o", str(target), "--quiet", CRYPT_PASSWORD=STRONG
        )
        assert result.returncode == 0, result.stderr
        assert target.read_bytes() == NONCE16_PLAINTEXT


class TestWorkerNoticesADeadHost:
    """gitlab#402: a worker re-parented before the death signal was armed stops."""

    def test_the_real_parent_is_the_host(self) -> None:
        from openssl_encrypt.modules.plugin_system import plugin_sandbox

        assert plugin_sandbox._host_is_gone(os.getppid()) is False
        assert plugin_sandbox._host_is_gone(None) is False

    def test_another_parent_means_the_host_is_gone(self) -> None:
        from openssl_encrypt.modules.plugin_system import plugin_sandbox

        assert plugin_sandbox._host_is_gone(os.getppid() + 1) is True


class TestTrustIsConfirmedAtTheTerminal:
    """gitlab#403 review: standard input cannot confirm a keyserver key."""

    @staticmethod
    def _bundle():
        from openssl_encrypt.modules.key_bundle import PublicKeyBundle

        bundle = PublicKeyBundle.__new__(PublicKeyBundle)
        for field, value in (
            ("name", "alice"),
            ("email", "alice@example.com"),
            ("fingerprint", "ab" * 32),
            ("encryption_algorithm", "ML-KEM-768"),
            ("signing_algorithm", "ML-DSA-65"),
            ("created_at", "2026-01-01T00:00:00Z"),
        ):
            object.__setattr__(bundle, field, value)
        return bundle

    def test_the_answer_decides(self, capsys) -> None:
        from openssl_encrypt.modules.key_resolver import default_trust_callback

        bundle = self._bundle()
        assert default_trust_callback(bundle, ask=lambda prompt: " Yes ") is True
        assert default_trust_callback(bundle, ask=lambda prompt: "") is False
        assert default_trust_callback(bundle, ask=lambda prompt: "maybe") is False
        assert "ab" * 32 in capsys.readouterr().err

    def test_nobody_to_ask_means_not_trusted_and_says_why(self, capsys) -> None:
        from openssl_encrypt.modules.key_resolver import default_trust_callback

        assert default_trust_callback(self._bundle(), ask=lambda prompt: None) is False
        assert "terminal" in capsys.readouterr().err

    @pytest.mark.skipif(sys.platform == "win32", reason="needs a session without a terminal")
    def test_standard_input_does_not_answer(self) -> None:
        script = (
            "import sys\n"
            "from openssl_encrypt.unittests.test_backlog_g6_1410 import "
            "TestTrustIsConfirmedAtTheTerminal as T\n"
            "from openssl_encrypt.modules.key_resolver import default_trust_callback\n"
            "print('TRUSTED' if default_trust_callback(T._bundle()) else 'REFUSED')\n"
        )
        result = subprocess.run(
            [sys.executable, "-c", script],
            input="y\nyes\ny\n",
            capture_output=True,
            text=True,
            timeout=120,
            cwd=REPO_ROOT,
            start_new_session=True,  # no controlling terminal
        )
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip().endswith("REFUSED")
        assert "standard input is not asked" in result.stderr

    @staticmethod
    def _ask_through_a_pty(answer: bytes, tmp_path) -> tuple:
        """Run the default callback with a pseudo-terminal as controlling terminal.

        Standard input is a pipe that says "y" and standard error is discarded,
        so only the terminal can show the key and only the terminal can answer.

        Returns:
            ``(verdict, everything the terminal displayed)``.
        """
        import pty
        import select

        verdict_file = tmp_path / "verdict"
        script = (
            "import os, sys\n"
            "sys.stdin = open(os.devnull)\n"
            "sys.stderr = open(os.devnull, 'w')\n"
            "os.dup2(sys.stderr.fileno(), 2)\n"
            "os.dup2(sys.stdin.fileno(), 0)\n"
            "from openssl_encrypt.unittests.test_backlog_g6_1410 import "
            "TestTrustIsConfirmedAtTheTerminal as T\n"
            "from openssl_encrypt.modules.key_resolver import default_trust_callback\n"
            "verdict = 'TRUSTED' if default_trust_callback(T._bundle()) else 'REFUSED'\n"
            f"open({str(verdict_file)!r}, 'w').write(verdict)\n"
        )
        pid, master = pty.fork()
        if pid == 0:  # pragma: no cover - the child process
            os.chdir(REPO_ROOT)
            os.execv(sys.executable, [sys.executable, "-c", script])
        shown = b""
        answered = False
        repeats = 0
        try:
            while True:
                ready, _, _ = select.select([master], [], [], 3 if answered else 120)
                if not ready:
                    # The prompt drops whatever was typed before it finished
                    # showing the question; an answer sent the moment the
                    # question appeared can be among that. Type it again.
                    if answered and repeats < 40:
                        repeats += 1
                        try:
                            os.write(master, answer)
                        except OSError:
                            break
                        continue
                    break
                try:
                    data = os.read(master, 4096)
                except OSError:
                    break
                if not data:
                    break
                shown += data
                if not answered and b"[y/N]: " in shown:
                    os.write(master, answer)
                    answered = True
        finally:
            os.close(master)
            os.waitpid(pid, 0)
        verdict = verdict_file.read_text() if verdict_file.exists() else "NO VERDICT"
        return verdict, shown.decode("utf-8", "replace")

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX pseudo-terminal")
    def test_yes_at_the_terminal_trusts_and_the_key_is_shown_there(self, tmp_path) -> None:
        """A real terminal is not seekable; open(..., 'r+') could never ask on one."""
        verdict, shown = self._ask_through_a_pty(b"y\n", tmp_path)
        assert verdict == "TRUSTED", shown
        # stderr is discarded in the child: the fingerprint reached the terminal
        assert "ab" * 32 in shown
        assert "KEYSERVER KEY VERIFICATION" in shown

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX pseudo-terminal")
    def test_no_at_the_terminal_does_not_trust(self, tmp_path) -> None:
        verdict, shown = self._ask_through_a_pty(b"n\n", tmp_path)
        assert verdict == "REFUSED", shown
        verdict, shown = self._ask_through_a_pty(b"\n", tmp_path)
        assert verdict == "REFUSED", shown

    def test_a_caller_with_its_own_way_of_asking_gets_the_details_on_stderr(self, capsys) -> None:
        from openssl_encrypt.modules.key_resolver import default_trust_callback

        asked = []
        assert default_trust_callback(self._bundle(), ask=lambda q: asked.append(q) or "y")
        assert asked == ["Trust and import this key? [y/N]: "]
        assert "Fingerprint: " + "ab" * 32 in capsys.readouterr().err

    def test_no_callback_that_trusts_without_asking_ships(self) -> None:
        from openssl_encrypt.modules import key_resolver

        assert not hasattr(key_resolver, "silent_trust_callback")
        for directory, _subdirs, files in os.walk(os.path.join(PACKAGE, "modules")):
            for name in files:
                if name.endswith(".py"):
                    with open(os.path.join(directory, name), encoding="utf-8") as handle:
                        assert "OPENSSL_ENCRYPT_TESTING" not in handle.read(), name
