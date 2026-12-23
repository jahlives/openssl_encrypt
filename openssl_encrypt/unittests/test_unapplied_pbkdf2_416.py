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
count is dropped with a warning (``UNAPPLIED_PBKDF2_COUNT_REFUSED`` refuses
that too). The 1.5 line has no PBKDF2 stage on any topology and applies the
rule to its sequential chain as well; on the 1.4 line the sequential chain
runs PBKDF2 and is left alone.

The same class through three more doors: the envelope fast-path rekey (it
copied the source's derivation and its claim into the new header), the
keystore wrapper (it built a configuration with every stage off) and a
configuration whose stages are written where the derivation does not read.

Reading is unchanged: the fixtures in testfiles/gitlab416 were written by
v1.4.9.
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
    rekey_file,
)
from openssl_encrypt.modules.keystore_wrapper import (
    decrypt_file_with_keystore,
    encrypt_file_with_keystore,
)

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "testfiles", "gitlab416")
PASSWORD = b"Correct-Horse-Battery-Staple-9!x"
NEW_PASSWORD = b"A-New-Password-For-416-Rekey!9z"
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
        self.assertIn("does not run PBKDF2", str(ctx.exception))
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

    def test_stages_written_where_the_derivation_does_not_read(self):
        """The derivation takes hash rounds from the top level only."""
        self._refused(
            {
                "derivation_config": {"hash_config": {"sha256": 1000}, "kdf_config": {}},
                "pbkdf2_iterations": 100000,
            }
        )
        # ... and its KDF records from the nested kdf_config once there is one
        self._refused(
            {
                "derivation_config": {"kdf_config": {}},
                "argon2": dict(ARGON2),
                "pbkdf2_iterations": 100000,
            }
        )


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
                self.assertEqual(err.count("NONE of them are applied"), 1, err)  # said once
                self.assertIn("1000 PBKDF2 iterations were asked for", err)
                self.assertIn("pbkdf2_iterations=1000", err)
                # ... and what does stretch, by name
                self.assertIn("What stretches the password", err)
                self.assertIn("Argon2" if "argon2" in config else "sha256 (10 rounds)", err)
                self.assertNotIn("Nothing in this configuration", err)
                kdf_config = _header(self.out)["derivation_config"]["kdf_config"]
                self.assertNotIn("pbkdf2", kdf_config)
                self.assertTrue(any("PBKDF2" in text for text in json_output._warnings))
                self.assertEqual(
                    decrypt_file(self.out, None, PASSWORD, quiet=True), b"gitlab#416\n"
                )

    def test_members_that_ask_for_nothing_are_taken_out_without_a_word(self):
        for member in ({"rounds": 0}, {"rounds": -5}, {"rounds": None}, {}):
            with self.subTest(member=member):
                if os.path.exists(self.out):
                    os.remove(self.out)
                result, err = self._encrypt({"sha256": 10, "pbkdf2": dict(member)})
                self.assertTrue(result)
                self.assertEqual(err, "")
                self.assertNotIn("pbkdf2", _header(self.out)["derivation_config"]["kdf_config"])
        result, err = self._encrypt({"sha256": 10, "pbkdf2_iterations": -1})
        self.assertTrue(result)
        self.assertEqual(err, "")

    def test_the_warning_does_not_claim_stretching_that_is_not_there(self):
        """Cannot happen behind the refusal; the text is conditional all the same."""
        with mock.patch.object(crypt_core, "_stretching_stages", return_value=[]):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                crypt_core._drop_unapplied_pbkdf2_for_writing({"pbkdf2_iterations": 7}, 14, None)
        self.assertIn("Nothing in this configuration stretches the password", err.getvalue())
        self.assertNotIn("What stretches", err.getvalue())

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

    def test_the_gate_is_about_the_topologies_without_pbkdf2(self):
        config = {"pbkdf2_iterations": 1000}
        with self.assertRaises(ValueError):
            crypt_core._reject_unapplied_pbkdf2(config, 14, None)
        with self.assertRaises(ValueError):
            crypt_core._reject_unapplied_pbkdf2(config, 13, "independent")
        self.assertEqual(crypt_core.PBKDF2_CHAIN_STAGE, not LINE_15)
        if crypt_core.PBKDF2_CHAIN_STAGE:
            # the sequential chain of this line runs PBKDF2: not this gate's business
            crypt_core._reject_unapplied_pbkdf2(config, 13, "sequential")
            crypt_core._reject_unapplied_pbkdf2(config, 9, None)
        else:
            # no PBKDF2 stage on any topology
            for version, mode in ((13, "sequential"), (9, None)):
                with self.assertRaises(ValueError):
                    crypt_core._reject_unapplied_pbkdf2(config, version, mode)
                crypt_core._reject_unapplied_pbkdf2(dict(config, sha256=10), version, mode)

    def test_hkdf_only_refusal_reads_what_the_derivation_reads(self):
        """Hash rounds in a nested derivation_config are not run: HKDF stays alone."""
        nested = {
            "derivation_config": {
                "hash_config": {"sha256": 1000},
                "kdf_config": {"hkdf": dict(HKDF)},
            }
        }
        with self.assertRaises(Exception) as ctx:
            crypt_core._kdf_security_preflight_independent(nested, True)
        self.assertIn("HKDF", str(ctx.exception))
        # a configuration built from a file's metadata is not judged (reading unchanged)
        crypt_core._kdf_security_preflight_independent(
            dict(nested, _is_from_decryption_metadata=True), True
        )
        crypt_core._kdf_security_preflight_independent(
            {"hkdf": dict(HKDF), "_is_from_decryption_metadata": True}, True
        )

    def test_the_derivation_and_the_checks_read_the_same_places(self):
        """What the checks do not count, the derivation does not run - by key."""
        salt = b"0123456789abcdef"

        def key(config):
            config = dict(config, _is_from_decryption_metadata=True)
            derived = crypt_core.generate_key_independent_xor(
                PASSWORD, salt, config, quiet=True, algorithm="aes-gcm", format_version=14
            )[0]
            return bytes(derived)

        bare = key({})
        # hash rounds only inside derivation_config: not run
        self.assertEqual(
            key({"derivation_config": {"hash_config": {"sha256": 50}, "kdf_config": {}}}), bare
        )
        # a top-level KDF record next to a derivation_config: not run
        self.assertEqual(key({"derivation_config": {"kdf_config": {}}, "argon2": ARGON2}), bare)
        # counted and run
        for config in (
            {"sha256": 50},
            {"argon2": dict(ARGON2)},
            {"derivation_config": {"kdf_config": {"argon2": dict(ARGON2)}}},
        ):
            with self.subTest(config=config):
                self.assertTrue(crypt_core._independent_config_stretches(config))
                self.assertNotEqual(key(config), bare)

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
        # written, but not where the derivation reads
        self.assertFalse(stretches({"derivation_config": {"hash_config": {"sha256": 1000}}}))
        self.assertFalse(
            stretches({"derivation_config": {"kdf_config": {}}, "argon2": {"enabled": True}})
        )
        self.assertFalse(stretches({"argon2": "yes"}))  # nothing the derivation could run
        self.assertEqual(
            crypt_core._independent_stretching_stages({"sha256": 7, "scrypt": {"enabled": 1}}),
            ["sha256 (7 rounds)", "scrypt"],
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
        other, count = crypt_core._without_unapplied_pbkdf2(config, 13, "sequential")
        if crypt_core.PBKDF2_CHAIN_STAGE:
            self.assertIs(other, config)  # the chain runs it: nothing to take out
            self.assertEqual(count, 0)
        else:
            self.assertEqual(count, 7)
            self.assertNotIn("pbkdf2", other)
        # nothing to take out: the same object
        clean = {"sha256": 10, "pbkdf2_iterations": 0}
        self.assertIs(crypt_core._without_unapplied_pbkdf2(clean, 14, None)[0], clean)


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
                if "hkdf" in name:  # HKDF does not stretch
                    self.assertIn("Nothing else in the header stretches", notes[0])
                else:
                    self.assertIn("sha256 (10 rounds)", notes[0])

    def test_no_note_without_recorded_rounds(self):
        metadata = _header(os.path.join(FIXTURES, "v149_v14_sha256_pbkdf2.enc"))
        del metadata["derivation_config"]["kdf_config"]["pbkdf2"]
        self.assertFalse(
            [n for n in assess_decrypt_compatibility(metadata)["notes"] if "PBKDF2" in n]
        )


def _stretches(path) -> bool:
    """Whether the derivation a header records stretches the password."""
    derivation = _header(path)["derivation_config"]
    return crypt_core._independent_config_stretches(
        crypt_core._flatten_derivation_config(derivation)
    )


class TestHeaderHelper(unittest.TestCase):
    """Which headers carry PBKDF2 rounds that were never applied."""

    def _meta(self, **members):
        meta = {"derivation_config": {"kdf_config": {"pbkdf2": {"rounds": 5}}}}
        meta.update(members)
        return meta

    def test_it_follows_the_topology_a_reader_derives_on(self):
        rounds = crypt_core._unapplied_pbkdf2_rounds
        for version, mode in (
            (9, None),
            (9, "independent"),
            (11, None),
            (12, None),
            (13, None),
            (13, "sequential"),
            (13, "independent"),
            (14, None),
            (14, "sequential"),
        ):
            with self.subTest(version=version, mode=mode):
                meta = self._meta(format_version=version)
                if mode is not None:
                    meta["xor_mode"] = mode
                independent = crypt_core._envelope_routes_independent(
                    version, meta.get("xor_mode", "sequential")
                )
                self.assertEqual(rounds(meta), 5 if independent else 0)

    def test_format_13_without_xor_mode_is_a_sequential_file(self):
        """A header is read: no xor_mode means sequential (the writer records it).

        ``_routes_independent_xor(13, None)`` is the WRITER's question ("no
        mode chosen yet") and answers the opposite; the header helper must
        not use it.
        """
        self.assertTrue(crypt_core._routes_independent_xor(13, None))
        self.assertFalse(crypt_core._envelope_routes_independent(13, "sequential"))
        self.assertEqual(crypt_core._unapplied_pbkdf2_rounds(self._meta(format_version=13)), 0)

    def test_values_that_are_no_count(self):
        for record in (0, -1, True, "5", None, {"rounds": 0}, {"rounds": "5"}, {}):
            with self.subTest(record=record):
                meta = {
                    "format_version": 14,
                    "derivation_config": {"kdf_config": {"pbkdf2": record}},
                }
                self.assertEqual(crypt_core._unapplied_pbkdf2_rounds(meta), 0)
        for meta in (None, [], {"format_version": "x"}, {"format_version": 14}):
            self.assertEqual(crypt_core._unapplied_pbkdf2_rounds(meta), 0)


class TestReconstructedCommand(unittest.TestCase):
    """``info`` must not suggest an option that ``encrypt`` refuses."""

    def _lines(self, meta):
        return crypt_core._reconstruct_cli_from_metadata(meta).splitlines()

    def test_no_live_option_for_a_file_whose_rounds_were_never_applied(self):
        path = os.path.join(FIXTURES, "v149_v14_hkdf_pbkdf2.enc")
        lines = self._lines(_header(path))
        self.assertFalse([ln for ln in lines if ln.strip().startswith("--pbkdf2-iterations")])
        self.assertTrue([ln for ln in lines if ln.strip().startswith("#") and "1000000" in ln])
        if not LINE_15:
            self.assertTrue([ln for ln in lines if "never applied" in ln])

    def test_no_live_option_for_a_sequential_file_either(self):
        meta = {"derivation_config": {"kdf_config": {"pbkdf2": {"rounds": 100000}}}}
        lines = self._lines(meta)
        self.assertFalse([ln for ln in lines if ln.strip().startswith("--pbkdf2-iterations")])
        self.assertTrue([ln for ln in lines if "--pbkdf2-iterations 100000" in ln])


class TestEnvelopeFastPathRekey(_Files):
    """The header-only rekey copied the source's derivation - and its claim."""

    def _copy(self, name):
        shutil.copy(os.path.join(FIXTURES, name), self.out)
        return open(self.out, "rb").read()

    def _fast(self):
        return crypt_core._rekey_envelope_fast(
            self.out, None, PASSWORD, NEW_PASSWORD, in_place=True, quiet=True
        )

    def test_a_source_with_unapplied_pbkdf2_rounds_is_re_encrypted_in_full(self):
        """{hkdf, pbkdf2 100000} by v1.4.9: the new key must not be HKDF-only again."""
        before = self._copy("v149_v14_envelope_hkdf_pbkdf2.enc")
        self.assertEqual(crypt_core._unapplied_pbkdf2_rounds(_header(self.out)), 100000)
        self.assertFalse(_stretches(self.out))
        self.assertTrue(rekey_file(self.out, None, PASSWORD, NEW_PASSWORD, quiet=True))
        self.assertNotEqual(open(self.out, "rb").read(), before)
        header = _header(self.out)
        self.assertNotIn("pbkdf2", header["derivation_config"]["kdf_config"])
        self.assertEqual(crypt_core._unapplied_pbkdf2_rounds(header), 0)
        self.assertTrue(_stretches(self.out))  # real stretching for the new password
        self.assertEqual(decrypt_file(self.out, None, NEW_PASSWORD, quiet=True), b"hello\n")
        with self.assertRaises(Exception):
            decrypt_file(self.out, None, PASSWORD, quiet=True)

    def test_the_fast_path_leaves_an_unstretched_source_alone(self):
        before = self._copy("v149_v14_envelope_hkdf_pbkdf2.enc")
        self.assertFalse(self._fast())  # the caller falls back to the full path
        self.assertEqual(open(self.out, "rb").read(), before)
        self.assertEqual(decrypt_file(self.out, None, PASSWORD, quiet=True), b"hello\n")

    def _with_a_recovery_code(self, name):
        from openssl_encrypt.modules.recovery_slots import generate_recovery_code

        self._copy(name)
        code = generate_recovery_code()
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertTrue(
                crypt_core.add_recovery_slots(
                    self.out,
                    None,
                    [{"type": "recovery_code", "code": code}],
                    in_place=True,
                    password=PASSWORD,
                )
            )
        self.assertTrue(_header(self.out)["encryption"].get("dek_slots"))
        return code

    def _data_key(self, **credential):
        with contextlib.redirect_stderr(io.StringIO()):
            return bytes(crypt_core._recover_envelope_dek(_header(self.out), **credential))

    def test_real_stretching_next_to_the_inert_record_keeps_the_header_only_path(self):
        """{sha256 rounds, pbkdf2 1000} by v1.4.9, with a recovery slot: the
        header-only rekey must not send it to the full path, which drops the
        slots (and refuses without --allow-drop-recovery)."""
        code = self._with_a_recovery_code("v149_v14_envelope_sha256_pbkdf2.enc")
        self.assertEqual(crypt_core._unapplied_pbkdf2_rounds(_header(self.out)), 1000)
        self.assertTrue(_stretches(self.out))
        payload = open(self.out, "rb").read().split(b":", 1)[1]
        slots = _header(self.out)["encryption"]["dek_slots"]
        data_key = self._data_key(recovery_code=code)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertTrue(rekey_file(self.out, None, PASSWORD, NEW_PASSWORD, quiet=False))
        self.assertIn("envelope fast-path", err.getvalue())
        self.assertIn("PBKDF2", err.getvalue())
        self.assertEqual(open(self.out, "rb").read().split(b":", 1)[1], payload)  # header only
        header = _header(self.out)
        self.assertEqual(header["encryption"]["dek_slots"], slots, "the slots were not kept")
        self.assertNotIn("pbkdf2", header["derivation_config"]["kdf_config"])
        self.assertEqual(crypt_core._unapplied_pbkdf2_rounds(header), 0)
        self.assertTrue(_stretches(self.out))
        self.assertEqual(decrypt_file(self.out, None, NEW_PASSWORD, quiet=True), b"hello\n")
        with self.assertRaises(Exception):
            decrypt_file(self.out, None, PASSWORD, quiet=True)
        # the recovery code still opens the same data key, the new password too
        self.assertEqual(self._data_key(recovery_code=code), data_key)
        self.assertEqual(self._data_key(password=NEW_PASSWORD), data_key)

    def test_the_inert_record_is_taken_out_in_its_flat_form_too(self):
        strip = crypt_core._strip_unapplied_pbkdf2_members
        derivation = {
            "salt": "x",
            "pbkdf2_iterations": 5,
            "kdf_config": {"pbkdf2": {"rounds": 9}, "pbkdf2_iterations": 7, "argon2": {"a": 1}},
            "hash_config": {"sha256": 10, "pbkdf2_iterations": 3},
        }
        self.assertTrue(strip(derivation))
        self.assertEqual(
            derivation,
            {
                "salt": "x",
                "pbkdf2_iterations": 0,
                "kdf_config": {"pbkdf2_iterations": 0, "argon2": {"a": 1}},
                "hash_config": {"sha256": 10, "pbkdf2_iterations": 0},
            },
        )
        clean = {"salt": "x", "kdf_config": {"argon2": {}}, "hash_config": {"pbkdf2_iterations": 0}}
        self.assertFalse(strip(clean))
        for odd in (None, [], "x", {"kdf_config": []}):
            self.assertFalse(strip(odd))

    def test_an_unstretched_source_with_slots_says_why_it_is_re_encrypted(self):
        self._with_a_recovery_code("v149_v14_envelope_hkdf_pbkdf2.enc")
        before = open(self.out, "rb").read()
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(Exception) as ctx:
            rekey_file(self.out, None, PASSWORD, NEW_PASSWORD, quiet=True)
        text = err.getvalue() + str(ctx.exception)
        self.assertIn("--allow-drop-recovery", text)
        self.assertIn("does not stretch the password", text)
        self.assertIn("PBKDF2 rounds are not applied", text)
        self.assertEqual(open(self.out, "rb").read(), before)

    def test_the_reason_for_an_unstretched_source(self):
        reasons = crypt_core._rekey_full_reencrypt_reasons
        common = dict(
            requested_algorithm=False,
            requested_derivation=False,
            hardware_token=False,
            pepper=False,
            parallel_kdf=False,
            pqc_key=False,
            weak_format=False,
            format_version=14,
        )
        self.assertIn("PBKDF2 rounds are not applied", reasons(unstretched=True, **common))
        self.assertNotIn("stretch", reasons(**common))

    def test_a_source_whose_derivation_stretches_nothing_is_left_alone_too(self):
        self._encrypt({"sha256": 0}, envelope=True)
        before = open(self.out, "rb").read()
        self.assertFalse(_stretches(self.out))
        self.assertFalse(self._fast())
        self.assertEqual(open(self.out, "rb").read(), before)

    def test_a_stretched_source_still_takes_the_fast_path(self):
        self._encrypt({"sha256": 10}, envelope=True)
        payload = open(self.out, "rb").read().split(b":", 1)[1]
        self.assertTrue(self._fast())
        self.assertEqual(open(self.out, "rb").read().split(b":", 1)[1], payload)  # header only
        self.assertEqual(decrypt_file(self.out, None, NEW_PASSWORD, quiet=True), b"gitlab#416\n")
        with self.assertRaises(Exception):
            decrypt_file(self.out, None, PASSWORD, quiet=True)

    def test_the_command_line_never_asks_for_the_fast_path(self):
        """It hands rekey_file a configuration, and the fast path needs none."""
        self._encrypt({"sha256": 10}, envelope=True)
        password_file = os.path.join(self.tmp, "pw")
        with open(password_file, "wb") as handle:
            handle.write(PASSWORD)
        with mock.patch.object(crypt_core, "rekey_file", return_value=True) as rekey:
            code, _out, err = _run_cli(
                [
                    "rekey",
                    "-i",
                    self.out,
                    "--password-file",
                    password_file,
                    "--rekey-password-file",
                    password_file,
                    "--quiet",
                ]
            )
        self.assertEqual(code, 0, err)
        self.assertIsInstance(rekey.call_args.kwargs["hash_config"], dict)


class TestKeystoreWrapper(_Files):
    """It built a configuration with every stage off when it was given none."""

    def test_no_configuration_means_the_default_of_encrypt_file(self):
        self.assertTrue(encrypt_file_with_keystore(self.src, self.out, PASSWORD, quiet=True))
        self.assertTrue(_stretches(self.out))
        header = _header(self.out)
        self.assertNotIn("pbkdf2", header["derivation_config"]["kdf_config"])
        self.assertEqual(crypt_core._unapplied_pbkdf2_rounds(header), 0)
        plain = os.path.join(self.tmp, "back")
        self.assertTrue(decrypt_file_with_keystore(self.out, plain, PASSWORD, quiet=True))
        self.assertEqual(open(plain, "rb").read(), b"gitlab#416\n")

    def test_what_reaches_encrypt_file(self):
        from openssl_encrypt.modules import keystore_wrapper

        class _Stop(Exception):
            """Raised in place of the encryption: only the hand-over is looked at."""

        with mock.patch.object(
            keystore_wrapper, "original_encrypt_file", side_effect=_Stop
        ) as inner:

            def passed(*args, **kwargs):
                with self.assertRaises(_Stop):
                    encrypt_file_with_keystore(self.src, self.out, PASSWORD, *args, **kwargs)
                return inner.call_args.kwargs["hash_config"]

            self.assertIsNone(passed(quiet=True))
            # the key ID travels in the configuration: the default, spelled out
            config = passed(quiet=True, key_id="k-416")
            self.assertEqual(config["pqc_keystore_key_id"], "k-416")
            self.assertTrue(crypt_core._independent_config_stretches(config))
            self.assertFalse(crypt_core._pbkdf2_claims(config))
            # a configuration of the caller: passed on as a copy, never changed
            given = {"sha256": 10}
            config = passed(given, quiet=True, key_id="k")
            self.assertEqual(given, {"sha256": 10})
            self.assertIsNot(config, given)
            self.assertEqual(config["sha256"], 10)
            self.assertFalse(crypt_core._pbkdf2_claims(config))

    def test_a_configuration_that_stretches_nothing_gets_no_help_from_the_wrapper(self):
        """As a direct encrypt_file call: a count and nothing else is refused."""
        for config in ({"pbkdf2_iterations": 100000}, {"sha256": 0, "pbkdf2_iterations": 5}):
            with self.subTest(config=config):
                given = dict(config)
                with self.assertRaises(Exception) as direct:
                    encrypt_file(self.src, self.out, PASSWORD, hash_config=dict(config), quiet=True)
                with self.assertRaises(Exception) as wrapped:
                    encrypt_file_with_keystore(self.src, self.out, PASSWORD, given, quiet=True)
                self.assertEqual(str(wrapped.exception), str(direct.exception))
                self.assertIn("does not run PBKDF2", str(wrapped.exception))
                self.assertEqual(given, config)
                self.assertFalse(os.path.exists(self.out))

    def test_the_count_of_the_signature_is_not_recorded_on_the_default_derivation(self):
        given = {"sha256": 10}
        self.assertTrue(
            encrypt_file_with_keystore(
                self.src, self.out, PASSWORD, given, pbkdf2_iterations=100000, quiet=True
            )
            if not LINE_15
            else encrypt_file_with_keystore(self.src, self.out, PASSWORD, given, quiet=True)
        )
        self.assertEqual(given, {"sha256": 10})
        self.assertNotIn("pbkdf2", _header(self.out)["derivation_config"]["kdf_config"])

    @unittest.skipIf(LINE_15, "the 1.5 line has no PBKDF2 stage on any topology")
    def test_the_sequential_chain_keeps_the_count_of_the_signature(self):
        """There PBKDF2 really runs: what was written before is written now."""
        given = {"sha256": 10}
        self.assertTrue(
            encrypt_file_with_keystore(
                self.src,
                self.out,
                PASSWORD,
                given,
                pbkdf2_iterations=3,
                quiet=True,
                format_version=13,
                xor_mode="sequential",
            )
        )
        self.assertEqual(given, {"sha256": 10})
        header = _header(self.out)
        self.assertEqual(header["derivation_config"]["kdf_config"]["pbkdf2"]["rounds"], 3)
        self.assertEqual(decrypt_file(self.out, None, PASSWORD, quiet=True), b"gitlab#416\n")

    def test_a_file_of_the_1_4_9_wrapper_is_read_as_before(self):
        """Written by v1.4.9 with no configuration: unstretched, 100000 rounds claimed."""
        path = os.path.join(FIXTURES, "v149_keystore_wrapper_default.enc")
        header = _header(path)
        self.assertEqual(header["derivation_config"]["kdf_config"]["pbkdf2"]["rounds"], 100000)
        self.assertFalse(_stretches(path))
        plain = os.path.join(self.tmp, "back")
        self.assertTrue(decrypt_file_with_keystore(path, plain, PASSWORD, quiet=True))
        self.assertEqual(open(plain, "rb").read(), b"hello\n")
        self.assertEqual(decrypt_file(path, None, PASSWORD, quiet=True), b"hello\n")
        notes = [n for n in assess_decrypt_compatibility(header)["notes"] if "PBKDF2" in n]
        self.assertEqual(len(notes), 1)
        self.assertIn("not applied", notes[0])
        self.assertIn("Nothing else in the header stretches the password", notes[0])


class TestOtherWriters(_Files):
    """The same rule wherever encrypt_file decides late or writes more."""

    def _big(self):
        with open(self.src, "wb") as handle:
            handle.write(b"gitlab#416\n" * 1024)
        return b"gitlab#416\n" * 1024

    def test_a_request_that_only_becomes_independent_at_the_streaming_decision(self):
        """format 9 is sequential; a streamed file is written on the latest format."""
        plain = self._big()
        kwargs = {"format_version": 9, "streaming_threshold": 1024}
        with self.assertRaises(Exception) as ctx:
            self._encrypt({"pbkdf2_iterations": 1000}, **kwargs)
        self.assertIn("does not run PBKDF2", str(ctx.exception))
        self.assertEqual(os.listdir(self.tmp), ["plain"])
        result, err = self._encrypt({"sha256": 10, "pbkdf2_iterations": 1000}, **kwargs)
        self.assertTrue(result)
        self.assertEqual(err.count("NONE of them are applied"), 1, err)
        header = _header(self.out)
        self.assertTrue(
            crypt_core._envelope_routes_independent(
                header["format_version"], header.get("xor_mode", "sequential")
            )
        )
        self.assertNotIn("pbkdf2", header["derivation_config"]["kdf_config"])
        self.assertEqual(decrypt_file(self.out, None, PASSWORD, quiet=True), plain)

    def test_the_sequential_chain_through_the_api(self):
        config = {"sha256": 10, "pbkdf2_iterations": 3}
        kwargs = {"format_version": 13, "xor_mode": "sequential"}
        if LINE_15:
            # no PBKDF2 stage on any topology: the same rule as everywhere
            with self.assertRaises(Exception) as ctx:
                self._encrypt({"pbkdf2_iterations": 3}, **kwargs)
            self.assertIn("does not run PBKDF2", str(ctx.exception))
            self.assertEqual(os.listdir(self.tmp), ["plain"])
            result, err = self._encrypt(dict(config), **kwargs)
            self.assertTrue(result)
            self.assertEqual(err.count("NONE of them are applied"), 1, err)
            self.assertIn("sha256 (10 rounds)", err)
            self.assertNotIn("pbkdf2", _header(self.out)["derivation_config"]["kdf_config"])
        else:
            # PBKDF2 runs there and is recorded truthfully
            result, err = self._encrypt(dict(config), **kwargs)
            self.assertTrue(result)
            self.assertNotIn("NONE of them", err)
            header = _header(self.out)
            self.assertEqual(header["derivation_config"]["kdf_config"]["pbkdf2"]["rounds"], 3)
        self.assertEqual(_header(self.out).get("xor_mode"), "sequential")
        self.assertEqual(decrypt_file(self.out, None, PASSWORD, quiet=True), b"gitlab#416\n")

    def test_envelope_and_recovery_slot(self):
        for extra in (
            {"envelope": True},
            {
                "recovery_credentials": [
                    {
                        "type": "passphrase",
                        "passphrase": "a recovery passphrase for 416!",
                        "time_cost": 1,
                        "memory_cost": 8192,
                        "parallelism": 1,
                    }
                ]
            },
        ):
            with self.subTest(extra=sorted(extra)):
                if os.path.exists(self.out):
                    os.remove(self.out)
                with self.assertRaises(Exception):
                    self._encrypt({"pbkdf2_iterations": 1000, "hkdf": dict(HKDF)}, **extra)
                self.assertFalse(os.path.exists(self.out))
                result, err = self._encrypt({"sha256": 10, "pbkdf2_iterations": 1000}, **extra)
                self.assertTrue(result)
                self.assertEqual(err.count("NONE of them are applied"), 1, err)
                header = _header(self.out)
                self.assertTrue(header["encryption"].get("wrapped_dek"))
                self.assertNotIn("pbkdf2", header["derivation_config"]["kdf_config"])
                self.assertEqual(
                    decrypt_file(self.out, None, PASSWORD, quiet=True), b"gitlab#416\n"
                )

    def test_parallel_derivation(self):
        with self.assertRaises(Exception) as ctx:
            self._encrypt({"pbkdf2_iterations": 1000}, parallel_kdf=True)
        self.assertIn("does not run PBKDF2", str(ctx.exception))
        self.assertFalse(os.path.exists(self.out))
        result, err = self._encrypt(
            {"sha256": 10, "sha512": 10, "pbkdf2_iterations": 1000}, parallel_kdf=True
        )
        self.assertTrue(result)
        self.assertEqual(err.count("NONE of them are applied"), 1, err)
        self.assertNotIn("pbkdf2", _header(self.out)["derivation_config"]["kdf_config"])
        self.assertEqual(decrypt_file(self.out, None, PASSWORD, quiet=True), b"gitlab#416\n")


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

    def test_only_the_writing_commands_take_a_template(self):
        """`decrypt` has no template option: the refusal cannot reach a reader."""
        plain = os.path.join(self.tmp, "back")
        code, _out, err = _run_cli(
            [
                "decrypt",
                "-i",
                os.path.join(FIXTURES, "v149_v14_hkdf_pbkdf2.enc"),
                "-o",
                plain,
                "-t",
                self._plant("t416g", pbkdf2_iterations=1000000, hkdf=dict(HKDF)),
                "--password-file",
                self.password_file,
            ]
        )
        self.assertEqual(code, 2, err)
        self.assertIn("unrecognized arguments", err)
        # ... and without it the files of earlier releases decrypt as before
        for fixture in ("v149_v14_hkdf_pbkdf2.enc", "v149_v14_sha256_pbkdf2.enc"):
            with self.subTest(fixture=fixture):
                if os.path.exists(plain):
                    os.remove(plain)
                code, _out, err = _run_cli(
                    [
                        "decrypt",
                        "-i",
                        os.path.join(FIXTURES, fixture),
                        "-o",
                        plain,
                        "--password-file",
                        self.password_file,
                        "--quiet",
                    ]
                )
                self.assertEqual(code, 0, err)
                self.assertEqual(open(plain, "rb").read(), b"hello\n")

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
