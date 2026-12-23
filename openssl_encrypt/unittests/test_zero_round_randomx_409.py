#!/usr/bin/env python3
"""Files whose key does not depend on the password (gitlab#409).

Releases 1.4.2 to 1.4.9 recorded a RandomX stage with rounds 0 when a RandomX
option was given without ``--enable-randomx``. On the independent-XOR path the
zero-round component cancels the initial-hash component, so such a file
decrypts with ANY password. The fixtures in ``testfiles/gitlab409`` were
written by the tagged releases (test data only, password
``Right-Password-409!``, content ``secret plaintext 409``):

* ``v149_default_fernet.enc``: v1.4.9 ``encrypt --randomx-mode fast``
* ``v149_default_aes_gcm.enc``: v1.4.9 ``encrypt --randomx-mode fast --algorithm aes-gcm``
* ``v147_independent_xor_aes_gcm.enc``: v1.4.7, the same with ``--independent-xor``
* ``v149_api_envelope_aes_gcm.enc``: v1.4.9 ``encrypt_file(..., envelope=True)``

The 1.4 line keeps decrypting them (and says what they are, whatever
``--quiet`` is and in the ``--json`` document); the 1.5 line refuses unless
``OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF=randomx`` is set. No path writes such a
file.
"""

import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from openssl_encrypt.modules import crypt_cli, crypt_core
from openssl_encrypt.modules.crypt_core import decrypt_file, encrypt_file

# Line constant: the 1.4 line reproduces the derivation for decryption.
DECRYPTS = crypt_core.ZERO_ROUND_RANDOMX_DECRYPTS_BY_DEFAULT

FIXTURES = os.path.join(os.path.dirname(__file__), "testfiles", "gitlab409")
FILES = (
    "v149_default_fernet.enc",
    "v149_default_aes_gcm.enc",
    "v147_independent_xor_aes_gcm.enc",
    "v149_api_envelope_aes_gcm.enc",
)
PLAINTEXT = b"secret plaintext 409\n"
RIGHT = "Right-Password-409!"
WRONG = "Some-Other-Password-000?"
# the switch of the 1.5 line: a token of its own
HATCH = {"OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF": "randomx-zero-round"}
# a fifth fixture: v1.4.9 `encrypt --randomx-mode fast --sha256-rounds 5` - the
# stage contributed nothing, the key still depends on the password
PARTIAL = "v149_sha256_rounds_fernet.enc"
# a sixth: v1.4.9 `encrypt --randomx-mode fast --sha384-rounds 100000` - sha384 is
# recorded but never run by the independent derivation: any password opens it
UNAPPLIED_HASH = "v149_sha384_rounds_fernet.enc"


def _run_cli(argv, env=None):
    out, err = io.StringIO(), io.StringIO()
    old_argv = sys.argv
    sys.argv = ["crypt.py", *argv]
    patched = dict(os.environ)
    for name in (
        "PYTEST_CURRENT_TEST",
        "CRYPT_PASSWORD",
        "OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF",
        "OPENSSL_ENCRYPT_ALLOW_DROPPED_RANDOMX",
    ):
        patched.pop(name, None)
    patched.update(env or {})
    try:
        from openssl_encrypt.modules.json_output import reset_emitted

        reset_emitted()
        with mock.patch.dict(os.environ, patched, clear=True):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    crypt_cli.main()
                    code = 0
                except SystemExit as exc:
                    code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    finally:
        sys.argv = old_argv
    return code, out.getvalue(), err.getvalue()


class _Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.out = os.path.join(self.tmp, "plain.out")

    def _decrypt(self, name, password, *options, env=None):
        merged = {"CRYPT_PASSWORD": password}
        merged.update(env or {})
        return _run_cli(
            ["decrypt", "-i", os.path.join(FIXTURES, name), "-o", self.out, *options], merged
        )

    def _content(self):
        with open(self.out, "rb") as handle:
            return handle.read()


class TestTheFilesOfRelease149(_Case):
    def test_they_decrypt_on_the_14_line_and_are_refused_on_the_15_line(self):
        for name in FILES:
            for password in (RIGHT, WRONG):
                with self.subTest(name=name, password=password):
                    code, _stdout, err = self._decrypt(name, password, "--no-estimate")
                    if DECRYPTS:
                        self.assertEqual(code, 0, err)
                        self.assertEqual(self._content(), PLAINTEXT)
                        self.assertIn("does NOT depend on its password", err)
                        os.unlink(self.out)
                    else:
                        self.assertNotEqual(code, 0)
                        self.assertFalse(os.path.exists(self.out))
                        self.assertIn("ran zero times", err)
                        self.assertIn("1.4.10", err)
                        self.assertIn("OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF=randomx-zero-round", err)
                    self.assertNotIn(password, err)

    def test_the_recovery_switch_opens_them_on_both_lines(self):
        for name in FILES:
            with self.subTest(name=name):
                code, _stdout, err = self._decrypt(name, WRONG, "--no-estimate", env=HATCH)
                self.assertEqual(code, 0, err)
                self.assertEqual(self._content(), PLAINTEXT)
                self.assertIn("does NOT depend on its password", err)
                os.unlink(self.out)

    def test_quiet_does_not_hide_what_the_file_is(self):
        env = None if DECRYPTS else HATCH
        code, _stdout, err = self._decrypt(FILES[1], RIGHT, "--quiet", "--no-estimate", env=env)
        self.assertEqual(code, 0, err)
        self.assertIn("does NOT depend on its password", err)
        self.assertIn("encrypt the data again", err)

    def test_the_json_document_carries_the_warning(self):
        env = None if DECRYPTS else HATCH
        code, stdout, err = self._decrypt(
            FILES[1], RIGHT, "--json", "--quiet", "--no-estimate", env=env
        )
        self.assertEqual(code, 0, err)
        document = json.loads(stdout.strip().splitlines()[-1])
        self.assertEqual(document["status"], "ok")
        self.assertEqual(len(document["warnings"]), 1)
        self.assertIn("does NOT depend on its password", document["warnings"][0])
        # the warning names the file it is about (batch runs)
        self.assertIn(FILES[1], document["warnings"][0])

    def test_a_refusal_under_json_is_one_error_document(self):
        if DECRYPTS:
            self.skipTest("the 1.4 line decrypts these files")
        code, stdout, _err = self._decrypt(FILES[1], RIGHT, "--json", "--no-estimate")
        self.assertNotEqual(code, 0)
        lines = [line for line in stdout.strip().splitlines() if line.strip()]
        self.assertEqual(len(lines), 1)
        document = json.loads(lines[0])
        self.assertEqual(document["status"], "error")
        # the reason comes from the header alone: it is in the document
        self.assertIn("ran zero times", document["error"]["message"])
        self.assertIn("randomx-zero-round", document["error"]["message"])

    def test_the_api(self):
        source = os.path.join(FIXTURES, FILES[1])
        err = io.StringIO()
        env = dict(os.environ)
        env.pop("OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF", None)
        env.pop("OPENSSL_ENCRYPT_ALLOW_DROPPED_RANDOMX", None)
        with mock.patch.dict(os.environ, env, clear=True), contextlib.redirect_stderr(err):
            if DECRYPTS:
                self.assertTrue(decrypt_file(source, self.out, WRONG.encode(), quiet=True))
                self.assertEqual(self._content(), PLAINTEXT)
                self.assertIn("does NOT depend on its password", err.getvalue())
            else:
                with self.assertRaises(Exception):
                    decrypt_file(source, self.out, WRONG.encode(), quiet=True)
                self.assertFalse(os.path.exists(self.out))

    def test_a_healthy_file_gets_no_such_warning(self):
        src = os.path.join(self.tmp, "plain")
        with open(src, "wb") as handle:
            handle.write(PLAINTEXT)
        enc = os.path.join(self.tmp, "healthy.enc")
        config = {
            "sha256": 2,
            "argon2": {
                "enabled": True,
                "time_cost": 1,
                "memory_cost": 8192,
                "parallelism": 1,
                "hash_len": 32,
                "type": 2,
                "rounds": 1,
            },
        }
        encrypt_file(src, enc, RIGHT.encode(), quiet=True, algorithm="aes-gcm", hash_config=config)
        code, stdout, err = _run_cli(
            ["decrypt", "-i", enc, "-o", self.out, "--json", "--no-estimate"],
            {"CRYPT_PASSWORD": RIGHT},
        )
        self.assertEqual(code, 0, err)
        self.assertNotIn("does NOT depend", err)
        self.assertNotIn("warnings", json.loads(stdout.strip().splitlines()[-1]))
        os.unlink(self.out)
        code, _stdout, _err = _run_cli(
            ["decrypt", "-i", enc, "-o", self.out, "--no-estimate"], {"CRYPT_PASSWORD": WRONG}
        )
        self.assertNotEqual(code, 0)


class TestNothingWritesSuchAFile(_Case):
    ZERO_ROUND = {
        "sha256": 0,
        "randomx": {"enabled": True, "rounds": 0, "mode": "light", "height": 1, "hash_len": 32},
    }

    def setUp(self):
        super().setUp()
        self.src = os.path.join(self.tmp, "plain")
        with open(self.src, "wb") as handle:
            handle.write(PLAINTEXT)
        self.enc = os.path.join(self.tmp, "new.enc")

    def test_encrypt_file_refuses_the_configuration(self):
        for extra in ({}, {"envelope": True}):
            with self.subTest(extra=extra), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(Exception):
                    encrypt_file(
                        self.src,
                        self.enc,
                        RIGHT.encode(),
                        quiet=True,
                        algorithm="aes-gcm",
                        hash_config=dict(self.ZERO_ROUND),
                        **extra,
                    )
                self.assertFalse(os.path.exists(self.enc))

    def test_the_recovery_switch_does_not_make_it_writable(self):
        with mock.patch.dict(os.environ, HATCH), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(Exception):
                encrypt_file(
                    self.src,
                    self.enc,
                    RIGHT.encode(),
                    quiet=True,
                    algorithm="aes-gcm",
                    hash_config=dict(self.ZERO_ROUND),
                )
        self.assertFalse(os.path.exists(self.enc))

    def test_the_helper_only_answers_for_a_decryption(self):
        allowed = crypt_core._zero_round_randomx_recovery
        record = {"enabled": True, "rounds": 0}
        with mock.patch.dict(os.environ, HATCH), contextlib.redirect_stderr(io.StringIO()):
            self.assertTrue(allowed({"_is_from_decryption_metadata": True}, record))
            self.assertFalse(
                allowed(
                    {"_is_from_decryption_metadata": True, "_deny_zero_round_randomx": True},
                    record,
                )
            )
            self.assertFalse(allowed({}, record))
            self.assertFalse(allowed(None, record))
            self.assertFalse(
                allowed(
                    {"_is_from_decryption_metadata": True, "_deny_dropped_stage_recovery": True},
                    record,
                )
            )
            for rounds in (1, 10, -1, None, True, False, "0", 0.0):
                self.assertFalse(
                    allowed({"_is_from_decryption_metadata": True}, {"rounds": rounds}), rounds
                )

    def test_the_command_line_spellings_of_the_old_releases(self):
        for options in (
            ("--randomx-mode", "fast"),
            ("--randomx-height", "2"),
            ("--randomx-hash-len", "32", "--randomx-mode", "fast"),
        ):
            with self.subTest(options=options):
                seen = {}

                def spy(*args, **kwargs):
                    seen["hash_config"] = kwargs.get(
                        "hash_config", args[3] if len(args) > 3 else {}
                    )
                    return True

                with mock.patch.object(crypt_cli, "encrypt_file", side_effect=spy):
                    code, _stdout, err = _run_cli(
                        ["encrypt", "-i", self.src, "-o", self.enc, "--force-password", *options],
                        {"CRYPT_PASSWORD": RIGHT},
                    )
                if "hash_config" not in seen:
                    # refused before the encryption: nothing was written
                    self.assertNotEqual(code, 0, err)
                    continue
                self.assertIsInstance(seen["hash_config"], dict)
                record = seen["hash_config"].get("randomx", {})
                if record.get("enabled"):
                    self.assertGreaterEqual(record.get("rounds", 0), 1, record)

    def test_a_rekey_of_such_a_file_writes_no_password_independent_file(self):
        source = os.path.join(self.tmp, "envelope.enc")
        shutil.copy(os.path.join(FIXTURES, "v149_api_envelope_aes_gcm.enc"), source)
        before = open(source, "rb").read()
        target = os.path.join(self.tmp, "rekeyed.enc")
        with mock.patch.dict(os.environ, HATCH), contextlib.redirect_stderr(io.StringIO()):
            try:
                crypt_core.rekey_file(
                    source, target, WRONG.encode(), b"New-Password-409-x!", quiet=True
                )
            except Exception:
                pass
            self.assertEqual(open(source, "rb").read(), before)
            if os.path.exists(target):
                self.assertEqual(
                    crypt_core.zero_round_kdf_stages(
                        crypt_core.extract_file_metadata(target)["metadata"]
                    ),
                    [],
                )
                with self.assertRaises(Exception):
                    decrypt_file(target, self.out, WRONG.encode(), quiet=True)


class TestDetection(unittest.TestCase):
    def test_stages(self):
        stages = crypt_core.zero_round_kdf_stages
        kdf = {
            "scrypt": {"enabled": False, "rounds": 0},
            "argon2": {"enabled": True, "rounds": 10},
            "randomx": {"enabled": True, "rounds": 0},
            "hkdf": {"enabled": True, "rounds": 0},
            "balloon": {"enabled": True, "rounds": False},
        }
        self.assertEqual(stages({"derivation_config": {"kdf_config": kdf}}), ["randomx", "hkdf"])
        self.assertEqual(
            stages({"hash_config": {"scrypt": {"enabled": True, "rounds": 0}}}), ["scrypt"]
        )
        for odd in (
            None,
            7,
            {},
            {"derivation_config": 3},
            {"derivation_config": {"kdf_config": []}},
        ):
            self.assertEqual(stages(odd), [])

    def test_the_fixtures_are_flagged(self):
        for name in FILES:
            with self.subTest(name=name):
                metadata = crypt_core.extract_file_metadata(os.path.join(FIXTURES, name))[
                    "metadata"
                ]
                self.assertEqual(crypt_core.zero_round_kdf_stages(metadata), ["randomx"])
                assessment = crypt_core.assess_decrypt_compatibility(metadata)
                texts = assessment["notes"] + [issue["detail"] for issue in assessment["issues"]]
                flagged = [text for text in texts if "key derivation stage ran zero times" in text]
                self.assertEqual(len(flagged), 1, texts)
                self.assertIn("does not depend on its password", flagged[0])
                self.assertEqual(assessment["decryptable"], DECRYPTS)

    def test_info_says_it(self):
        code, _stdout, err = _run_cli(["info", "-i", os.path.join(FIXTURES, FILES[0])])
        self.assertEqual(code, 0, err)
        self.assertIn("key derivation stage ran zero times: randomx", err)

    def test_another_stage_is_a_note(self):
        metadata = {
            "format_version": 14,
            "xor_mode": "independent",
            "derivation_config": {"kdf_config": {"scrypt": {"enabled": True, "rounds": 0}}},
        }
        assessment = crypt_core.assess_decrypt_compatibility(metadata)
        self.assertTrue(any("ran zero times: scrypt" in note for note in assessment["notes"]))


class TestJsonWarnings(unittest.TestCase):
    def test_envelope(self):
        from openssl_encrypt.modules import json_output

        json_output.reset_emitted()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            json_output.emit_json({"a": 1})
        self.assertEqual(json.loads(out.getvalue()), {"status": "ok", "data": {"a": 1}})
        json_output.reset_emitted()
        json_output.add_warning("first")
        json_output.add_warning("first")
        json_output.add_warning("second")
        self.assertEqual(json_output.pending_warnings(), ["first", "second"])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            json_output.emit_json_error("no")
        self.assertEqual(json.loads(out.getvalue())["warnings"], ["first", "second"])
        json_output.reset_emitted()
        self.assertEqual(json_output.pending_warnings(), [])


class TestAWriterCannotClaimToBeADecryption(_Case):
    """Review of gitlab#409: the decryption marker is no caller's to set."""

    def setUp(self):
        super().setUp()
        self.src = os.path.join(self.tmp, "plain")
        with open(self.src, "wb") as handle:
            handle.write(PLAINTEXT)
        self.enc = os.path.join(self.tmp, "new.enc")

    def _config(self):
        return {
            "_is_from_decryption_metadata": True,
            "sha256": 0,
            "randomx": {"enabled": True, "rounds": 0, "mode": "light", "height": 1},
        }

    def test_the_marker_in_the_configuration_changes_nothing(self):
        for label, extra in (
            ("independent", {}),
            ("sequential", {"format_version": 13, "xor_mode": "sequential"}),
            ("envelope", {"envelope": True}),
        ):
            for env in ({}, HATCH):
                with self.subTest(path=label, env=env):
                    config = self._config()
                    with mock.patch.dict(os.environ, env), contextlib.redirect_stderr(
                        io.StringIO()
                    ):
                        with self.assertRaises(Exception):
                            encrypt_file(
                                self.src,
                                self.enc,
                                RIGHT.encode(),
                                quiet=True,
                                algorithm="aes-gcm",
                                hash_config=config,
                                **extra,
                            )
                    self.assertFalse(os.path.exists(self.enc))
                    # the caller's dictionary is left as it was
                    self.assertTrue(config["_is_from_decryption_metadata"])
                    self.assertNotIn("_deny_dropped_stage_recovery", config)

    def test_the_writer_configuration(self):
        settle = crypt_core._writer_hash_config
        given = {"_is_from_decryption_metadata": True, "sha256": 3}
        settled = settle(given)
        self.assertIsNot(settled, given)
        self.assertNotIn("_is_from_decryption_metadata", settled)
        self.assertTrue(settled["_deny_dropped_stage_recovery"])
        self.assertEqual(settled["sha256"], 3)
        self.assertIsNone(settle(None))
        self.assertFalse(
            crypt_core._zero_round_randomx_recovery(settled, {"enabled": True, "rounds": 0})
        )

    def test_the_markers_are_not_written_into_the_file(self):
        import base64

        config = {
            "_is_from_decryption_metadata": True,
            "sha256": 2,
            "argon2": {
                "enabled": True,
                "time_cost": 1,
                "memory_cost": 8192,
                "parallelism": 1,
                "hash_len": 32,
                "type": 2,
                "rounds": 1,
            },
        }
        with contextlib.redirect_stderr(io.StringIO()):
            encrypt_file(
                self.src,
                self.enc,
                RIGHT.encode(),
                quiet=True,
                algorithm="aes-gcm",
                hash_config=config,
            )
            with open(self.enc, "rb") as handle:
                header = base64.b64decode(handle.read().split(b":")[0])
            self.assertNotIn(b"_deny_dropped_stage_recovery", header)
            self.assertNotIn(b"_is_from_decryption_metadata", header)
            self.assertTrue(decrypt_file(self.enc, self.out, RIGHT.encode(), quiet=True))
            with self.assertRaises(Exception):
                decrypt_file(self.enc, self.out + ".2", WRONG.encode(), quiet=True)


class TestWhatTheWarningSays(_Case):
    def test_disclosed_and_unauthenticated(self):
        text = crypt_core.ZERO_ROUND_RANDOMX_WARNING
        self.assertIn("anyone could have created or changed it", text)
        self.assertIn("proves nothing about who wrote it", text)
        metadata = crypt_core.extract_file_metadata(os.path.join(FIXTURES, FILES[0]))["metadata"]
        assessment = crypt_core.assess_decrypt_compatibility(metadata)
        texts = assessment["notes"] + [issue["detail"] for issue in assessment["issues"]]
        self.assertTrue(any("anyone could have created or changed it" in text for text in texts))
        if not DECRYPTS:
            _code, _stdout, err = self._decrypt(FILES[0], RIGHT, "--no-estimate")
            self.assertIn("anyone could have created or changed it", err)

    def test_a_header_only_rekey_says_what_to_do(self):
        source = os.path.join(self.tmp, "envelope.enc")
        shutil.copy(os.path.join(FIXTURES, "v149_api_envelope_aes_gcm.enc"), source)
        target = os.path.join(self.tmp, "rekeyed.enc")
        err = io.StringIO()
        if DECRYPTS:
            # the 1.4 line reads the file: the rekey is a FULL re-encryption
            # with a new file key under the default key derivation
            with contextlib.redirect_stderr(err):
                self.assertTrue(
                    crypt_core.rekey_file(
                        source, target, RIGHT.encode(), b"New-Password-409-x!", quiet=True
                    )
                )
                metadata = crypt_core.extract_file_metadata(target)["metadata"]
                self.assertEqual(crypt_core.zero_round_kdf_stages(metadata), [])
                self.assertTrue(decrypt_file(target, self.out, b"New-Password-409-x!", quiet=True))
                self.assertEqual(self._content(), PLAINTEXT)
                for wrong in (RIGHT.encode(), WRONG.encode()):
                    with self.assertRaises(Exception):
                        decrypt_file(target, self.out + ".x", wrong, quiet=True)
            self.assertIn("does NOT depend on its password", err.getvalue())
            return
        with contextlib.redirect_stderr(err):
            with self.assertRaises(Exception) as caught:
                crypt_core.rekey_file(
                    source, target, RIGHT.encode(), b"New-Password-409-x!", quiet=True
                )
        text = str(caught.exception) + err.getvalue()
        self.assertIn("ran zero times", text)
        self.assertNotIn("must be an integer", text)
        self.assertFalse(os.path.exists(target))


class TestOnlyADecryptionGetsTheRecovery(_Case):
    """Second review (R1): nothing that re-wraps the file key reproduces the stage."""

    def setUp(self):
        super().setUp()
        self.source = os.path.join(self.tmp, "envelope.enc")
        shutil.copy(os.path.join(FIXTURES, "v149_api_envelope_aes_gcm.enc"), self.source)
        self.before = open(self.source, "rb").read()
        self.target = os.path.join(self.tmp, "slots.enc")

    def _refused(self, call):
        with mock.patch.dict(os.environ, HATCH), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(Exception) as caught:
                call()
        self.assertIn("Decrypt it and encrypt the data again", str(caught.exception))
        self.assertEqual(open(self.source, "rb").read(), self.before)
        self.assertFalse(os.path.exists(self.target))

    def test_add_recovery_is_refused(self):
        from openssl_encrypt.modules.recovery_slots import generate_recovery_code

        for password in (RIGHT, WRONG):
            self._refused(
                lambda: crypt_core.add_recovery_slots(
                    self.source,
                    self.target,
                    [{"type": "recovery_code", "code": generate_recovery_code()}],
                    password=password.encode(),
                )
            )

    def test_remove_recovery_is_refused(self):
        self._refused(
            lambda: crypt_core.remove_recovery_slot(
                self.source, self.target, "any-slot", password=RIGHT.encode()
            )
        )

    def test_the_envelope_key_helper_never_takes_the_recovery(self):
        metadata = crypt_core.extract_file_metadata(self.source)["metadata"]
        for allow in (False, True):
            with mock.patch.dict(os.environ, HATCH), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(Exception):
                    crypt_core._derive_envelope_kek(
                        RIGHT.encode(),
                        metadata["derivation_config"],
                        "aes-gcm",
                        metadata["format_version"],
                        metadata.get("xor_mode", "sequential"),
                        allow_dropped_recovery=allow,
                    )

    def test_the_refusal_helper(self):
        refuse = crypt_core.refuse_header_rewrite_of_zero_round_file
        self.assertIsNone(refuse({"format_version": 14, "derivation_config": {}}, "change"))
        self.assertIsNone(refuse(None, "change"))
        metadata = crypt_core.extract_file_metadata(os.path.join(FIXTURES, PARTIAL))["metadata"]
        with self.assertRaises(ValueError) as caught:
            refuse(metadata, "change")
        self.assertIn("contributed nothing", str(caught.exception))


class TestTheSwitchOfThe15Line(_Case):
    """Second review (R3): a token of its own."""

    def test_the_other_tokens_do_not_open_the_file(self):
        if DECRYPTS:
            self.skipTest("the 1.4 line decrypts these files without a switch")
        for env in (
            {"OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF": "randomx"},
            {"OPENSSL_ENCRYPT_ALLOW_DROPPED_RANDOMX": "1"},
            {"OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF": "argon2,scrypt,balloon,hkdf,randomx"},
        ):
            with self.subTest(env=env):
                code, _stdout, err = self._decrypt(FILES[1], RIGHT, "--no-estimate", env=env)
                self.assertNotEqual(code, 0)
                self.assertFalse(os.path.exists(self.out))
                self.assertIn("randomx-zero-round", err)

    def test_the_token_is_read_from_a_list(self):
        given = crypt_core._zero_round_randomx_token_given
        for value, expected in (
            ("randomx-zero-round", True),
            (" hkdf , RANDOMX-ZERO-ROUND ", True),
            ("randomx", False),
            ("", False),
        ):
            with mock.patch.dict(os.environ, {"OPENSSL_ENCRYPT_ALLOW_DROPPED_KDF": value}):
                self.assertIs(given(), expected, value)


class TestAStageThatOnlyContributedNothing(_Case):
    """Second review (R4): with hash rounds the key still depends on the password."""

    def test_classification(self):
        kind = crypt_core.zero_round_randomx_file
        load = lambda name: crypt_core.extract_file_metadata(  # noqa: E731
            os.path.join(FIXTURES, name)
        )["metadata"]
        for name in FILES:
            self.assertIs(kind(load(name)), True, name)
        self.assertIs(kind(load(PARTIAL)), False)
        self.assertIsNone(kind({"format_version": 14, "derivation_config": {"kdf_config": {}}}))
        self.assertIsNone(kind(None))
        whole = crypt_core._zero_round_randomx_is_whole_key
        zero = {"enabled": True, "rounds": 0}
        self.assertTrue(whole({"randomx": zero}))
        self.assertTrue(whole({"randomx": zero, "sha256": 0, "pbkdf2_iterations": 1000}))
        self.assertTrue(whole({"randomx": zero, "argon2": {"enabled": True, "rounds": 0}}))
        self.assertTrue(whole({"randomx": zero, "scrypt": {"enabled": False, "rounds": 5}}))
        self.assertFalse(whole({"randomx": zero, "sha256": 5}))
        self.assertFalse(whole({"randomx": zero, "blake2b": {"rounds": 3}}))
        self.assertFalse(whole({"randomx": zero, "argon2": {"enabled": True, "rounds": 1}}))
        self.assertFalse(whole({"randomx": zero, "balloon": {"enabled": True, "rounds": 2}}))
        # scrypt / Balloon / HKDF run once whenever they are enabled, whatever rounds says
        for name in ("scrypt", "balloon", "hkdf"):
            self.assertFalse(whole({"randomx": zero, name: {"enabled": True, "rounds": 0}}), name)
            self.assertTrue(whole({"randomx": zero, name: {"enabled": False, "rounds": 9}}), name)
        # Argon2 without a rounds entry runs once
        self.assertFalse(whole({"randomx": zero, "argon2": {"enabled": True}}))
        # a hash that is only recorded changes nothing
        for name in sorted(crypt_core.UNAPPLIED_HASH_STAGES - {"whirlpool"}):
            self.assertTrue(whole({"randomx": zero, name: 100000}), name)
            self.assertTrue(whole({"randomx": zero, name: {"rounds": 100000}}), name)
        # the writers ran whirlpool: such a file is not password-independent
        self.assertFalse(whole({"randomx": zero, "whirlpool": 5}))
        # True is read as one round, as the derivation reads it
        self.assertFalse(whole({"randomx": zero, "sha256": True}))
        self.assertTrue(whole({"randomx": zero, "sha256": False}))
        for name in sorted(crypt_core.APPLIED_HASH_STAGES):
            self.assertFalse(whole({"randomx": zero, name: 1}), name)

    def test_the_file_needs_its_password_and_the_text_says_what_is_true(self):
        env = None if DECRYPTS else HATCH
        code, _stdout, err = self._decrypt(PARTIAL, WRONG, "--no-estimate", env=env)
        self.assertNotEqual(code, 0)
        self.assertFalse(os.path.exists(self.out) and os.path.getsize(self.out))
        code, _stdout, err = self._decrypt(PARTIAL, RIGHT, "--no-estimate", env=env)
        self.assertEqual(code, 0, err)
        self.assertEqual(self._content(), PLAINTEXT)
        self.assertIn("contributed nothing to the key", err)
        self.assertNotIn("does NOT depend on its password", err)

    def test_the_assessment(self):
        metadata = crypt_core.extract_file_metadata(os.path.join(FIXTURES, PARTIAL))["metadata"]
        assessment = crypt_core.assess_decrypt_compatibility(metadata)
        texts = assessment["notes"] + [issue["detail"] for issue in assessment["issues"]]
        flagged = [text for text in texts if "key derivation stage ran zero times" in text]
        self.assertEqual(len(flagged), 1, texts)
        self.assertIn("contributed nothing", flagged[0])
        self.assertNotIn("does not depend on its password", flagged[0])

    def test_refused_without_the_switch_on_the_15_line(self):
        if DECRYPTS:
            self.skipTest("the 1.4 line decrypts these files")
        code, _stdout, err = self._decrypt(PARTIAL, RIGHT, "--no-estimate")
        self.assertNotEqual(code, 0)
        self.assertIn("contributed nothing to the key", err)


class TestAHashThatIsOnlyRecorded(_Case):
    """Re-review (R4): only the hashes the derivation runs count."""

    def test_the_list_is_the_one_of_the_derivation(self):
        # the list of the WRITER (1.4.2 - 1.4.9): the applied stages of the 1.4
        # line, which include whirlpool also where this line no longer runs it
        self.assertEqual(
            crypt_core._ZERO_ROUND_HASHES, crypt_core.APPLIED_HASH_STAGES | {"whirlpool"}
        )
        self.assertFalse(crypt_core.APPLIED_HASH_STAGES & crypt_core.UNAPPLIED_HASH_STAGES)

    def test_each_name_changes_the_key_exactly_when_it_is_listed(self):
        salt = bytes(range(16))

        def key(config):
            with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(
                io.StringIO()
            ):
                derived = crypt_core.generate_key_independent_xor(
                    b"Pinned-To-The-Derivation-409",
                    salt,
                    dict(config, _is_from_decryption_metadata=True),
                    quiet=True,
                    algorithm="aes-gcm",
                    format_version=14,
                )[0]
            return bytes(derived)

        plain = key({})
        checked = 0
        for name in sorted(crypt_core.APPLIED_HASH_STAGES | crypt_core.UNAPPLIED_HASH_STAGES):
            try:
                changed = key({name: 3}) != plain
            except Exception:
                continue  # a hash whose module is not installed here
            checked += 1
            self.assertEqual(changed, name in crypt_core.APPLIED_HASH_STAGES, name)
        self.assertGreaterEqual(checked, 8)

    def test_the_file_of_release_149_is_password_independent(self):
        metadata = crypt_core.extract_file_metadata(os.path.join(FIXTURES, UNAPPLIED_HASH))[
            "metadata"
        ]
        self.assertEqual(metadata["derivation_config"]["hash_config"]["sha384"]["rounds"], 100000)
        self.assertIs(crypt_core.zero_round_randomx_file(metadata), True)
        assessment = crypt_core.assess_decrypt_compatibility(metadata)
        texts = assessment["notes"] + [issue["detail"] for issue in assessment["issues"]]
        self.assertTrue(any("does not depend on its password" in text for text in texts))
        self.assertFalse(any("contributed nothing" in text for text in texts))
        env = None if DECRYPTS else HATCH
        code, _stdout, err = self._decrypt(UNAPPLIED_HASH, WRONG, "--no-estimate", env=env)
        self.assertEqual(code, 0, err)
        self.assertEqual(self._content(), PLAINTEXT)
        self.assertIn("does NOT depend on its password", err)
        self.assertIn("anyone could have created or changed it", err)
        self.assertNotIn("contributed nothing", err)


class TestRefusingWins(_Case):
    """Re-review: OPENSSL_ENCRYPT_REFUSE_DROPPED_KDF=1 stops the recovery on both lines."""

    REFUSE = {"OPENSSL_ENCRYPT_REFUSE_DROPPED_KDF": "1"}

    def test_decrypt_is_refused(self):
        for extra in ({}, HATCH):
            with self.subTest(extra=extra):
                env = dict(self.REFUSE)
                env.update(extra)
                code, _stdout, err = self._decrypt(FILES[1], RIGHT, "--no-estimate", env=env)
                self.assertNotEqual(code, 0)
                self.assertFalse(os.path.exists(self.out))
                self.assertIn("ran zero times", err)
                self.assertIn("because OPENSSL_ENCRYPT_REFUSE_DROPPED_KDF=1 is set", err)
                self.assertIn("unset it", err)
                # no advice that cannot work while the variable is set
                self.assertNotIn("1.4.10", err)
                self.assertNotIn("or once with", err)

    def test_the_switch_is_not_read_then(self):
        env = dict(HATCH)
        env.update(self.REFUSE)
        with mock.patch.dict(os.environ, env):
            self.assertFalse(crypt_core._zero_round_randomx_token_given())
            self.assertTrue(crypt_core._zero_round_randomx_refused_by_user())
        with mock.patch.dict(os.environ, {"OPENSSL_ENCRYPT_REFUSE_DROPPED_KDF": "0"}):
            self.assertFalse(crypt_core._zero_round_randomx_refused_by_user())


class TestTheFileNameIsPutBack(_Case):
    def test_after_a_decryption_no_file_is_remembered(self):
        env = dict(os.environ)
        env.update(HATCH)
        with mock.patch.dict(os.environ, env), contextlib.redirect_stderr(io.StringIO()):
            self.assertTrue(
                decrypt_file(os.path.join(FIXTURES, FILES[1]), self.out, WRONG.encode(), quiet=True)
            )
        self.assertIsNone(crypt_core._ZERO_ROUND_CURRENT_FILE.get())
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(Exception):
                decrypt_file(os.path.join(self.tmp, "missing.enc"), self.out, b"x", quiet=True)
        self.assertIsNone(crypt_core._ZERO_ROUND_CURRENT_FILE.get())


class TestInfoAndDecryptSayTheSame(_Case):
    """Confirmation review: one reading of the header for both."""

    def _metadata(self, kdf_extra=None, hash_extra=None):
        kdf = {"randomx": {"enabled": True, "rounds": 0, "mode": "light", "height": 1}}
        kdf.update(kdf_extra or {})
        return {
            "format_version": 14,
            "xor_mode": "independent",
            "derivation_config": {
                "salt": "AAECAwQFBgcICQoLDA0ODw==",
                "hash_config": dict(hash_extra or {}),
                "kdf_config": kdf,
            },
        }

    def test_a_hash_name_inside_the_kdf_section_does_not_count(self):
        # the decrypt path takes only the KDF records from kdf_config
        metadata = self._metadata(kdf_extra={"sha256": 5, "blake2b": {"rounds": 9}})
        self.assertIs(crypt_core.zero_round_randomx_file(metadata), True)
        flat = crypt_core._zero_round_metadata_config(metadata)
        self.assertNotIn("sha256", flat)
        self.assertEqual(
            {name: flat.get(name) for name in ("sha256", "randomx")},
            {
                name: crypt_core._flatten_derivation_config(metadata["derivation_config"]).get(name)
                for name in ("sha256", "randomx")
            },
        )
        assessment = crypt_core.assess_decrypt_compatibility(metadata)
        texts = assessment["notes"] + [issue["detail"] for issue in assessment["issues"]]
        self.assertTrue(any("does not depend on its password" in text for text in texts))

    def test_the_hash_section_counts(self):
        self.assertIs(
            crypt_core.zero_round_randomx_file(
                self._metadata(hash_extra={"sha256": {"rounds": 5}})
            ),
            False,
        )
        self.assertIs(
            crypt_core.zero_round_randomx_file(
                self._metadata(hash_extra={"sha384": {"rounds": 5}})
            ),
            True,
        )
        self.assertIs(
            crypt_core.zero_round_randomx_file(
                self._metadata(hash_extra={"whirlpool": {"rounds": 5}})
            ),
            False,
        )

    def test_odd_headers(self):
        for odd in ({"derivation_config": {"hash_config": 3}}, {"derivation_config": []}, {}, None):
            self.assertEqual(crypt_core._zero_round_metadata_config(odd), {})

    def test_the_assessment_when_the_user_asked_to_refuse(self):
        metadata = crypt_core.extract_file_metadata(os.path.join(FIXTURES, FILES[1]))["metadata"]
        with mock.patch.dict(os.environ, {"OPENSSL_ENCRYPT_REFUSE_DROPPED_KDF": "1"}):
            assessment = crypt_core.assess_decrypt_compatibility(metadata)
        self.assertFalse(assessment["decryptable"])
        details = [issue["detail"] for issue in assessment["issues"]]
        self.assertTrue(
            any("OPENSSL_ENCRYPT_REFUSE_DROPPED_KDF=1 is set" in text for text in details)
        )
        self.assertFalse(any("still decrypts" in text for text in assessment["notes"]))
        env = dict(os.environ)
        env.pop("OPENSSL_ENCRYPT_REFUSE_DROPPED_KDF", None)
        with mock.patch.dict(os.environ, env, clear=True):
            assessment = crypt_core.assess_decrypt_compatibility(metadata)
        self.assertEqual(assessment["decryptable"], DECRYPTS)


if __name__ == "__main__":
    unittest.main()
