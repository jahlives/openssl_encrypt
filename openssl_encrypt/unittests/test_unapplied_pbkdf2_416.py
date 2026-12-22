#!/usr/bin/env python3
"""
gitlab#416 - a PBKDF2 iteration count on the independent-XOR derivation.

The independent derivation (the default since format 14) never runs PBKDF2.
Releases up to 1.4.9 still wrote a count from a template or from an API
``hash_config`` into the header and let it pass as key stretching in the
HKDF-only refusal: ``{"hkdf": enabled, "pbkdf2_iterations": 1000000}`` gave a
key of a few hash passes over the password under a header that claimed a
million PBKDF2 iterations.

Now a count is never recorded there and never counts as stretching. Where
nothing else stretches the request is refused; next to real stretching the
count is dropped with a warning (1.4 line) or refused (line constant).
Reading is unchanged: the two fixtures were written by v1.4.9.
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

from openssl_encrypt.modules import crypt_cli, crypt_core, json_output
from openssl_encrypt.modules.crypt_core import (
    EncryptionAlgorithm,
    assess_decrypt_compatibility,
    decrypt_file,
    encrypt_file,
)

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "testfiles", "gitlab416")
PASSWORD = b"Correct-Horse-Battery-Staple-9!x"
HKDF = {"enabled": True, "rounds": 1, "algorithm": "sha256", "info": "t416"}
ARGON2 = {
    "enabled": True,
    "time_cost": 1,
    "memory_cost": 8192,
    "parallelism": 1,
    "hash_len": 32,
    "type": 2,
    "rounds": 1,
}
#: the 1.5 line has no PBKDF2 stage at all (its template schema allows only 0)
LINE_15 = hasattr(crypt_core, "_check_removed_pbkdf2_chain")


def _header(path):
    """The public header (the 1.5 line hides it by default: read it as the tool does)."""
    return crypt_core.extract_file_metadata(path)["metadata"]


class _Files(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="t416-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.src = os.path.join(self.tmp, "plain")
        with open(self.src, "wb") as handle:
            handle.write(b"gitlab#416\n")
        self.out = os.path.join(self.tmp, "out.enc")
        json_output.reset_emitted()

    def _encrypt(self, hash_config, **kwargs):
        err = io.StringIO()
        kwargs.setdefault("quiet", True)
        kwargs.setdefault("algorithm", EncryptionAlgorithm.AES_GCM)
        with contextlib.redirect_stderr(err):
            result = encrypt_file(self.src, self.out, PASSWORD, hash_config=hash_config, **kwargs)
        return result, err.getvalue()


class TestOnlyStretchingAskedForIsRefused(_Files):
    """Nothing but PBKDF2 (or HKDF, which does not stretch) would protect the key."""

    def _refused(self, hash_config):
        with self.assertRaises(Exception) as ctx:
            self._encrypt(hash_config)
        self.assertIn("PBKDF2", str(ctx.exception))
        self.assertIn("independent", str(ctx.exception))
        self.assertEqual(os.listdir(self.tmp), ["plain"])
        return str(ctx.exception)

    def test_count_alone(self):
        text = self._refused({"pbkdf2_iterations": 1000000})
        for stage in ("Argon2", "scrypt", "Balloon", "RandomX"):
            self.assertIn(stage, text)

    def test_count_next_to_hkdf(self):
        self._refused({"pbkdf2_iterations": 1000000, "hkdf": dict(HKDF)})

    def test_nested_record(self):
        self._refused({"pbkdf2": {"rounds": 1000000}, "hkdf": dict(HKDF)})

    def test_derivation_config_shape(self):
        self._refused(
            {
                "derivation_config": {
                    "hash_config": {},
                    "kdf_config": {"pbkdf2": {"rounds": 5000}, "hkdf": dict(HKDF)},
                }
            }
        )

    def test_a_count_that_is_no_integer(self):
        for value in (True, 2.5, "1000"):
            with self.subTest(value=value):
                self._refused({"pbkdf2_iterations": value, "sha256": 10})

    def test_a_zero_count_is_no_request(self):
        result, err = self._encrypt({"pbkdf2_iterations": 0, "sha256": 10})
        self.assertTrue(result)
        self.assertNotIn("PBKDF2", err)


class TestCountNextToRealStretching(_Files):
    def _configs(self):
        return (
            {"sha256": 10, "pbkdf2_iterations": 1000},
            {"argon2": dict(ARGON2), "pbkdf2_iterations": 1000},
            {"sha256": 10, "pbkdf2": {"rounds": 1000}},
        )

    def test_dropped_and_said_or_refused(self):
        for config in self._configs():
            with self.subTest(config=sorted(config)):
                json_output.reset_emitted()
                if os.path.exists(self.out):
                    os.remove(self.out)
                given = json.loads(json.dumps(config))
                if crypt_core.UNAPPLIED_PBKDF2_COUNT_REFUSED:
                    with self.assertRaises(Exception) as ctx:
                        self._encrypt(given)
                    self.assertIn("PBKDF2", str(ctx.exception))
                    self.assertFalse(os.path.exists(self.out))
                    continue
                result, err = self._encrypt(given)  # quiet=True: said all the same
                self.assertTrue(result)
                self.assertEqual(given, config)  # the caller's dict is not changed
                self.assertEqual(err.count("is not applied"), 1, err)  # said once
                self.assertIn("pbkdf2_iterations=1000", err)
                kdf_config = _header(self.out)["derivation_config"]["kdf_config"]
                self.assertNotIn("pbkdf2", kdf_config)
                self.assertTrue(any("PBKDF2" in text for text in json_output._warnings))
                self.assertEqual(
                    decrypt_file(self.out, None, PASSWORD, quiet=True), b"gitlab#416\n"
                )

    def test_the_strict_line_refuses(self):
        with mock.patch.object(crypt_core, "UNAPPLIED_PBKDF2_COUNT_REFUSED", True):
            for config in self._configs():
                with self.subTest(config=sorted(config)):
                    with self.assertRaises(Exception) as ctx:
                        self._encrypt(dict(config))
                    self.assertIn("PBKDF2", str(ctx.exception))
                    self.assertEqual(os.listdir(self.tmp), ["plain"])


class TestGates(unittest.TestCase):
    def test_hkdf_only_refusal_does_not_count_pbkdf2(self):
        with self.assertRaises(Exception) as ctx:
            crypt_core._kdf_security_preflight_independent(
                {"hkdf": dict(HKDF), "pbkdf2_iterations": 1000000}, True
            )
        self.assertIn("HKDF", str(ctx.exception))
        self.assertNotIn("PBKDF2", str(ctx.exception))

    def test_the_gate_is_about_the_independent_topology(self):
        config = {"pbkdf2_iterations": 1000}
        with self.assertRaises(ValueError):
            crypt_core._reject_unapplied_pbkdf2(config, 14, None)
        with self.assertRaises(ValueError):
            crypt_core._reject_unapplied_pbkdf2(config, 13, "independent")
        # the sequential chain is not this gate's business
        crypt_core._reject_unapplied_pbkdf2(config, 13, "sequential")
        crypt_core._reject_unapplied_pbkdf2(config, 9, None)

    def test_what_counts_as_stretching(self):
        stretches = crypt_core._independent_config_stretches
        self.assertFalse(stretches({}))
        self.assertFalse(stretches({"hkdf": dict(HKDF)}))
        self.assertFalse(stretches({"sha384": 1000}))  # recorded, never run
        self.assertFalse(stretches({"argon2": {"enabled": False}}))
        self.assertTrue(stretches({"sha256": 1}))
        for stage in ("argon2", "scrypt", "balloon", "randomx"):
            self.assertTrue(stretches({stage: {"enabled": True}}), stage)
        self.assertTrue(
            stretches({"derivation_config": {"kdf_config": {"argon2": {"enabled": True}}}})
        )

    def test_strip_leaves_other_members_and_the_caller_alone(self):
        config = {
            "sha256": 10,
            "pbkdf2_iterations": 7,
            "pbkdf2": {"rounds": 7},
            "derivation_config": {"kdf_config": {"pbkdf2": {"rounds": 7}, "hkdf": dict(HKDF)}},
        }
        kept = json.loads(json.dumps(config))
        settled, count = crypt_core._without_unapplied_pbkdf2(config, 14, None)
        self.assertEqual(config, kept)
        self.assertEqual(count, 7)
        self.assertEqual(settled["pbkdf2_iterations"], 0)
        self.assertNotIn("pbkdf2", settled)
        self.assertNotIn("pbkdf2", settled["derivation_config"]["kdf_config"])
        self.assertIn("hkdf", settled["derivation_config"]["kdf_config"])
        same, none = crypt_core._without_unapplied_pbkdf2(config, 13, "sequential")
        self.assertIs(same, config)
        self.assertEqual(none, 0)


class TestFilesOfEarlierReleasesAreReadAsBefore(unittest.TestCase):
    """Written by v1.4.9: the header records PBKDF2 rounds that were never applied."""

    def test_they_decrypt(self):
        for name in ("v149_v14_hkdf_pbkdf2.enc", "v149_v14_sha256_pbkdf2.enc"):
            with self.subTest(name=name):
                path = os.path.join(FIXTURES, name)
                self.assertGreater(
                    _header(path)["derivation_config"]["kdf_config"]["pbkdf2"]["rounds"], 0
                )
                self.assertEqual(decrypt_file(path, None, PASSWORD, quiet=True), b"hello\n")
                with self.assertRaises(Exception):
                    decrypt_file(path, None, b"not the password", quiet=True)

    def test_info_says_the_rounds_were_not_applied(self):
        for name in ("v149_v14_hkdf_pbkdf2.enc", "v149_v14_sha256_pbkdf2.enc"):
            with self.subTest(name=name):
                result = assess_decrypt_compatibility(_header(os.path.join(FIXTURES, name)))
                self.assertTrue(result["decryptable"])
                self.assertEqual(result["issues"], [])
                notes = [note for note in result["notes"] if "PBKDF2" in note]
                self.assertEqual(len(notes), 1, result["notes"])
                self.assertIn("not applied", notes[0])
                self.assertIn("1000000" if "hkdf" in name else "1000", notes[0].replace(",", ""))

    def test_no_note_without_recorded_rounds(self):
        metadata = _header(os.path.join(FIXTURES, "v149_v14_sha256_pbkdf2.enc"))
        del metadata["derivation_config"]["kdf_config"]["pbkdf2"]
        self.assertFalse(
            [n for n in assess_decrypt_compatibility(metadata)["notes"] if "PBKDF2" in n]
        )


def _run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    old_argv = sys.argv
    sys.argv = ["crypt.py", *argv]
    try:
        json_output.reset_emitted()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                returned = crypt_cli.main()
                code = returned if isinstance(returned, int) else 0
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    finally:
        sys.argv = old_argv
    return code, out.getvalue(), err.getvalue()


class TestTemplateOnTheCommandLine(_Files):
    """A template is the route by which a count reached the default derivation."""

    def setUp(self):
        super().setUp()
        self.templates = os.path.join(self.tmp, "templates")
        os.mkdir(self.templates, 0o700)
        patcher = mock.patch.object(crypt_cli, "_template_dir", return_value=self.templates)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.password_file = os.path.join(self.tmp, "pw")
        with open(self.password_file, "wb") as handle:
            handle.write(PASSWORD)

    def _plant(self, name, **members):
        config = {"type": "id", "algorithm": "aes-gcm"}
        config.update(members)
        with open(os.path.join(self.templates, name + ".json"), "w") as handle:
            json.dump({"hash_config": config}, handle)
        return name

    def _encrypt_cli(self, template, *extra):
        return _run_cli(
            [
                "encrypt",
                "-i",
                self.src,
                "-o",
                self.out,
                "-t",
                template,
                "--password-file",
                self.password_file,
                *extra,
            ]
        )

    def test_count_with_hkdf_is_refused_also_quietly_and_as_json(self):
        name = self._plant("t416a", pbkdf2_iterations=1000000, hkdf=dict(HKDF))
        for extra in ((), ("--quiet",), ("--json",)):
            with self.subTest(extra=extra):
                code, out, err = self._encrypt_cli(name, *extra)
                self.assertEqual(code, 1, err)
                self.assertFalse(os.path.exists(self.out))
                if "--json" in extra and LINE_15:
                    # refused by the template schema there, which says so on
                    # stderr (no document for template errors on that line)
                    self.assertIn("pbkdf2", err.lower())
                elif "--json" in extra:
                    document = json.loads(out)
                    self.assertEqual(document["status"], "error")
                    self.assertIn("PBKDF2", document["error"]["message"])
                else:
                    self.assertIn("pbkdf2", err.lower())

    def test_count_next_to_real_stages_is_refused_too(self):
        name = self._plant("t416b", pbkdf2_iterations=600000, argon2=dict(ARGON2), sha256=10)
        code, _out, err = self._encrypt_cli(name, "--quiet")
        self.assertEqual(code, 1, err)
        self.assertIn("pbkdf2", err.lower())
        self.assertFalse(os.path.exists(self.out))

    def test_count_alone_is_refused(self):
        name = self._plant("t416c", pbkdf2_iterations=1000000)
        code, _out, err = self._encrypt_cli(name, "--quiet")
        self.assertEqual(code, 1, err)
        self.assertFalse(os.path.exists(self.out))

    def test_template_without_a_count_is_written(self):
        name = self._plant("t416d", pbkdf2_iterations=0, argon2=dict(ARGON2), sha256=10)
        code, _out, err = self._encrypt_cli(name, "--quiet")
        self.assertEqual(code, 0, err)
        self.assertNotIn("pbkdf2", _header(self.out)["derivation_config"]["kdf_config"])

    @unittest.skipIf(LINE_15, "the 1.5 line has no PBKDF2 stage on any topology")
    def test_the_sequential_chain_still_runs_and_records_it(self):
        name = self._plant("t416e", pbkdf2_iterations=3, sha256=10)
        code, _out, err = self._encrypt_cli(name, "--quiet", "--use-xor-composition")
        self.assertEqual(code, 0, err)
        header = _header(self.out)
        self.assertEqual(header["derivation_config"]["kdf_config"]["pbkdf2"]["rounds"], 3)
        self.assertEqual(decrypt_file(self.out, None, PASSWORD, quiet=True), b"gitlab#416\n")

    @unittest.skipIf(LINE_15, "the 1.5 line refuses the template in its schema")
    def test_rekey_with_such_a_template_is_refused_before_the_decrypt(self):
        encrypt_file(
            self.src,
            self.out,
            PASSWORD,
            hash_config={"sha256": 10},
            quiet=True,
            algorithm=EncryptionAlgorithm.AES_GCM,
        )
        before = open(self.out, "rb").read()
        name = self._plant("t416f", pbkdf2_iterations=1000000, hkdf=dict(HKDF))
        with mock.patch.object(crypt_core, "rekey_file") as rekey:
            code, _out, err = _run_cli(
                [
                    "rekey",
                    "-i",
                    self.out,
                    "-t",
                    name,
                    "--password-file",
                    self.password_file,
                    "--rekey-password-file",
                    self.password_file,
                ]
            )
        self.assertEqual(code, 1, err)
        self.assertIn("PBKDF2", err)
        rekey.assert_not_called()
        self.assertEqual(open(self.out, "rb").read(), before)


class TestRekeyOptionOnTheCommandLine(_Files):
    """``rekey --pbkdf2-iterations`` reached the same derivation with a count."""

    @unittest.skipIf(LINE_15, "the 1.5 line has no --pbkdf2-iterations")
    def test_refused_before_the_decrypt(self):
        encrypt_file(
            self.src,
            self.out,
            PASSWORD,
            hash_config={"sha256": 10},
            quiet=True,
            algorithm=EncryptionAlgorithm.AES_GCM,
        )
        before = open(self.out, "rb").read()
        password_file = os.path.join(self.tmp, "pw")
        with open(password_file, "wb") as handle:
            handle.write(PASSWORD)
        with mock.patch.object(crypt_core, "rekey_file") as rekey:
            code, _out, err = _run_cli(
                [
                    "rekey",
                    "-i",
                    self.out,
                    "--sha256-rounds",
                    "10",
                    "--pbkdf2-iterations",
                    "100000",
                    "--password-file",
                    password_file,
                    "--rekey-password-file",
                    password_file,
                ]
            )
        self.assertEqual(code, 1, err)
        self.assertIn("PBKDF2", err)
        rekey.assert_not_called()
        self.assertEqual(open(self.out, "rb").read(), before)


if __name__ == "__main__":
    unittest.main()
