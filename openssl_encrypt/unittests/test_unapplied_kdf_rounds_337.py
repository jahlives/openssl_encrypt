#!/usr/bin/env python3
"""KDF stages must not record rounds the independent path never runs (gitlab#337).

On the independent-XOR derivation (format_version 14 default; 11-13
independent) ``compute_kdf_independent`` runs scrypt (one ``hashlib.scrypt``
call), balloon (one ``_balloon`` instance) and hkdf (one HKDF derive) exactly
once and never reads their ``rounds`` member — yet the whole KDF sub-dict,
``rounds`` included, is copied into the file's metadata. A recorded
``rounds: 10`` therefore claims a work factor the key never received, the
same class as the never-applied hash stages of gitlab#294.

Policy pinned here (mirrors ``_reject_unapplied_hash_rounds``):

- new independent-path encryption REFUSES scrypt/balloon/hkdf ``rounds > 1``
  with an error naming the CLI flag (no silent normalisation); 0 / 1 / absent
  stay accepted and the CLI's implicit fill records 1;
- the sequential path (``--use-xor-composition``) is untouched — there the
  value is a genuine round loop;
- every DECRYPT path is untouched: committed fixtures and freshly written
  files carrying ``rounds: 10`` keep decrypting, byte-identically;
- the writer-KAT harness keeps its frozen vectors through the explicit
  test-only override ``encrypt_file(_test_only_allow_unapplied_kdf_params=True)``.

Templates keep their rounds (a real loop on the sequential chain) and are
recorded as one pass only when the run writes the independent path.
"""

import base64
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

from openssl_encrypt.modules import crypt_cli, crypt_core
from openssl_encrypt.modules.crypt_core import (
    UNAPPLIED_ROUNDS_KDF_STAGES,
    EncryptionAlgorithm,
    _reconstruct_cli_from_metadata,
    decrypt_file,
    encrypt_file,
)

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC_DIR = os.path.join(HERE, "testfiles", "format_spec")
KAT_DIR = os.path.join(SPEC_DIR, "writer_kat")

PASSWORD = b"Unapplied-Kdf-Rounds-337-Strong!"
PLAINTEXT = b"gitlab#337: rounds claimed must be rounds performed\n"

TINY_ARGON2 = {
    "enabled": True,
    "time_cost": 1,
    "memory_cost": 8192,
    "parallelism": 1,
    "hash_len": 32,
    "type": 2,
    "rounds": 1,
}


def _scrypt(rounds):
    return {"enabled": True, "n": 64, "r": 1, "p": 1, "rounds": rounds}


def _balloon(rounds):
    return {"enabled": True, "space_cost": 65536, "time_cost": 1, "delta": 4, "rounds": rounds}


def _hkdf(rounds):
    return {
        "enabled": True,
        "rounds": rounds,
        "algorithm": "sha256",
        "info": "openssl_encrypt_hkdf",
    }


def _stage_config(name, rounds):
    """A flat hash_config enabling exactly `name` (hkdf paired with argon2: HKDF-only is refused)."""
    cfg = {"sha256": 2, name: {"scrypt": _scrypt, "balloon": _balloon, "hkdf": _hkdf}[name](rounds)}
    if name == "hkdf":
        cfg["argon2"] = dict(TINY_ARGON2)
    return cfg


def _meta(path):
    with open(path, "rb") as fh:
        head = fh.read().split(b":", 1)[0]
    return json.loads(base64.b64decode(head))


def _kdf_entry(meta, name):
    return meta["derivation_config"]["kdf_config"][name]


def _run_cli(argv, env):
    out, err = io.StringIO(), io.StringIO()
    old_argv = sys.argv
    sys.argv = ["crypt.py", *argv]
    patched = dict(os.environ)
    patched.pop("PYTEST_CURRENT_TEST", None)
    patched.update(env)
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


class _Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.src = os.path.join(self.tmp, "plain.txt")
        with open(self.src, "wb") as fh:
            fh.write(PLAINTEXT)

    def _out(self, name):
        return os.path.join(self.tmp, name)

    def _roundtrip(self, enc_path):
        dec = enc_path + ".dec"
        decrypt_file(enc_path, dec, PASSWORD, quiet=True)
        with open(dec, "rb") as fh:
            return fh.read()


class TestIndependentPathRefusesClaimedRounds(_Tmp):
    """scrypt/balloon/hkdf rounds > 1 are refused where they would never run."""

    def test_registry_is_pinned(self):
        self.assertEqual(UNAPPLIED_ROUNDS_KDF_STAGES, frozenset({"scrypt", "balloon", "hkdf"}))

    def test_each_stage_refused_at_default_format_version(self):
        for name in sorted(UNAPPLIED_ROUNDS_KDF_STAGES):
            with self.subTest(stage=name):
                out = self._out(f"{name}.enc")
                # encrypt_file's secure_error_handler wraps the ValueError into a
                # ValidationError (details carried under pytest / --debug)
                with self.assertRaises(Exception) as ctx:
                    encrypt_file(
                        self.src,
                        out,
                        PASSWORD,
                        hash_config=_stage_config(name, 10),
                        algorithm=EncryptionAlgorithm.AES_GCM,
                        quiet=True,
                    )
                msg = str(ctx.exception)
                self.assertIn(name, msg)
                self.assertIn(f"--{name}-rounds", msg, msg="error must name the flag: " + msg)
                self.assertIn("gitlab#337", msg)
                self.assertIn("rounds=10", msg)
                self.assertFalse(os.path.exists(out), msg=f"{name}: no output may be written")

    def test_rounds_two_is_already_refused(self):
        with self.assertRaises(Exception):
            encrypt_file(
                self.src,
                self._out("two.enc"),
                PASSWORD,
                hash_config=_stage_config("scrypt", 2),
                algorithm=EncryptionAlgorithm.AES_GCM,
                quiet=True,
            )

    def test_explicit_independent_versions_refused_too(self):
        for fv, xor_mode in ((13, None), (13, "independent"), (11, None)):
            with self.subTest(format_version=fv, xor_mode=xor_mode):
                kw = {"format_version": fv}
                if xor_mode:
                    kw["xor_mode"] = xor_mode
                # encrypt_file's secure_error_handler wraps the ValueError into a
                # ValidationError (details carried under pytest / --debug)
                with self.assertRaises(Exception) as ctx:
                    encrypt_file(
                        self.src,
                        self._out(f"v{fv}.enc"),
                        PASSWORD,
                        hash_config=_stage_config("scrypt", 10),
                        algorithm=EncryptionAlgorithm.AES_GCM,
                        quiet=True,
                        **kw,
                    )
                self.assertIn("--scrypt-rounds", str(ctx.exception))

    def test_gate_is_not_stricter_than_the_derivation(self):
        """Any truthy `enabled` runs the stage; any non-int or > 1 rounds is a false record."""
        gate = crypt_core._reject_unapplied_kdf_rounds
        for enabled, rounds in ((1, 10), (True, 10.0), (True, "10"), (True, True), ("yes", 2)):
            with self.subTest(enabled=enabled, rounds=rounds):
                cfg = {"scrypt": {"enabled": enabled, "n": 64, "r": 1, "p": 1, "rounds": rounds}}
                with self.assertRaises(ValueError) as ctx:
                    gate(cfg, 14, None)
                self.assertIn("--scrypt-rounds", str(ctx.exception))
        for enabled, rounds in ((True, None), (True, 0), (True, 1), (0, 10), (False, 10)):
            with self.subTest(enabled=enabled, rounds=rounds):
                gate({"scrypt": {"enabled": enabled, "rounds": rounds}}, 14, None)
        gate({"scrypt": {"enabled": True}}, 14, None)  # absent
        # both shapes present: the top-level one is what the metadata copies
        with self.assertRaises(ValueError):
            gate(
                {
                    "scrypt": {"enabled": True, "rounds": 10},
                    "derivation_config": {"kdf_config": {"scrypt": {"enabled": True, "rounds": 1}}},
                },
                14,
                None,
            )
        gate({"scrypt": {"enabled": True, "rounds": 10}}, 13, "sequential")
        gate({"scrypt": {"enabled": True, "rounds": 10}}, 9, None)

    def test_streaming_upgrade_is_refused(self):
        """A sequential request that streaming upgrades to v14 is refused (derivation-site backstop)."""
        with mock.patch(
            "openssl_encrypt.modules.streaming.should_use_streaming", return_value=True
        ):
            with self.assertRaises(Exception) as ctx:
                encrypt_file(
                    self.src,
                    self._out("stream.enc"),
                    PASSWORD,
                    hash_config=_stage_config("scrypt", 3),
                    algorithm=EncryptionAlgorithm.AES_GCM,
                    format_version=9,
                    quiet=True,
                )
        self.assertIn("--scrypt-rounds", str(ctx.exception))
        self.assertFalse(os.path.exists(self._out("stream.enc")))

    def test_nested_derivation_config_shape_is_gated(self):
        nested = {
            "derivation_config": {
                "hash_config": {"sha256": {"rounds": 2}},
                "kdf_config": {"scrypt": _scrypt(10)},
            }
        }
        with self.assertRaises(ValueError) as ctx:
            crypt_core._reject_unapplied_kdf_rounds(nested, 14, None)
        self.assertIn("--scrypt-rounds", str(ctx.exception))

    def test_disabled_entry_with_large_rounds_is_not_a_claim(self):
        cfg = {
            "sha256": 2,
            "argon2": dict(TINY_ARGON2),
            "scrypt": dict(_scrypt(1000), enabled=False),
        }
        crypt_core._reject_unapplied_kdf_rounds(cfg, 14, None)  # must not raise

    def test_rounds_one_and_zero_accepted_and_recorded(self):
        for rounds in (1, 0):
            with self.subTest(rounds=rounds):
                out = self._out(f"scrypt{rounds}.enc")
                encrypt_file(
                    self.src,
                    out,
                    PASSWORD,
                    hash_config=_stage_config("scrypt", rounds),
                    algorithm=EncryptionAlgorithm.AES_GCM,
                    quiet=True,
                )
                self.assertEqual(_kdf_entry(_meta(out), "scrypt")["rounds"], rounds)
                self.assertEqual(self._roundtrip(out), PLAINTEXT)

    def test_hkdf_rounds_one_roundtrips(self):
        out = self._out("hkdf1.enc")
        encrypt_file(
            self.src,
            out,
            PASSWORD,
            hash_config=_stage_config("hkdf", 1),
            algorithm=EncryptionAlgorithm.AES_GCM,
            quiet=True,
        )
        self.assertEqual(_kdf_entry(_meta(out), "hkdf")["rounds"], 1)
        self.assertEqual(self._roundtrip(out), PLAINTEXT)

    def test_sequential_path_still_applies_and_records_rounds(self):
        """--use-xor-composition (v13 sequential) really loops: rounds 2 stays legal."""
        out = self._out("seq.enc")
        encrypt_file(
            self.src,
            out,
            PASSWORD,
            hash_config=_stage_config("scrypt", 2),
            algorithm=EncryptionAlgorithm.AES_GCM,
            xor_mode="sequential",
            quiet=True,
        )
        meta = _meta(out)
        self.assertEqual((meta["format_version"], meta["xor_mode"]), (13, "sequential"))
        self.assertEqual(_kdf_entry(meta, "scrypt")["rounds"], 2)
        self.assertEqual(self._roundtrip(out), PLAINTEXT)


class TestDecryptIsUntouched(_Tmp):
    """Files carrying rounds > 1 keep decrypting; only new writes are gated."""

    def test_override_writes_and_plain_decrypt_reads_rounds_ten(self):
        """The test-only override records 10; decrypt needs nothing special."""
        for name in sorted(UNAPPLIED_ROUNDS_KDF_STAGES):
            with self.subTest(stage=name):
                out = self._out(f"{name}-override.enc")
                encrypt_file(
                    self.src,
                    out,
                    PASSWORD,
                    hash_config=_stage_config(name, 10),
                    algorithm=EncryptionAlgorithm.AES_GCM,
                    quiet=True,
                    _test_only_allow_unapplied_kdf_params=True,
                )
                self.assertEqual(_kdf_entry(_meta(out), name)["rounds"], 10)
                self.assertEqual(self._roundtrip(out), PLAINTEXT)

    def test_recorded_rounds_do_not_change_the_key(self):
        """rounds 10 and rounds 1 derive the SAME independent-path key (the member is inert)."""
        salt = b"inert-rounds-337"
        keys = []
        for rounds in (1, 10):
            cfg = _stage_config("scrypt", rounds)
            key, _s, _c = crypt_core.generate_key_independent_xor(
                PASSWORD, salt, cfg, quiet=True, algorithm="aes-gcm", format_version=14
            )
            keys.append(bytes(key))
        self.assertEqual(keys[0], keys[1])

    def test_committed_writer_kat_with_scrypt_rounds_ten_decrypts(self):
        with open(os.path.join(KAT_DIR, "manifest.json"), "r", encoding="utf-8") as fh:
            manifest = json.load(fh)
        path = os.path.join(KAT_DIR, "wk01_v14_aesgcm.enc")
        meta = _meta(path)
        self.assertEqual(_kdf_entry(meta, "scrypt")["rounds"], 10, "fixture must carry the claim")
        self.assertEqual(meta["format_version"], 14)
        dec = self._out("wk01.dec")
        decrypt_file(path, dec, manifest["password"].encode(), quiet=True)
        with open(os.path.join(SPEC_DIR, "plain.txt"), "rb") as fh:
            expected = fh.read()
        with open(dec, "rb") as fh:
            self.assertEqual(fh.read(), expected)

    def test_committed_corpus_balloon_rounds_ten_decrypts(self):
        with open(os.path.join(SPEC_DIR, "manifest.json"), "r", encoding="utf-8") as fh:
            manifest = json.load(fh)
        path = os.path.join(SPEC_DIR, "v14_balloon.enc")
        meta = _meta(path)
        self.assertEqual(_kdf_entry(meta, "balloon")["rounds"], 10, "fixture must carry the claim")
        dec = self._out("balloon.dec")
        decrypt_file(path, dec, manifest["password"].encode(), quiet=True)
        with open(os.path.join(SPEC_DIR, manifest["plaintext_file"]), "rb") as fh:
            expected = fh.read()
        with open(dec, "rb") as fh:
            self.assertEqual(fh.read(), expected)


class TestCliRecordsWhatRuns(_Tmp):
    """The encrypt CLI fills 1 implicitly and refuses an explicit N > 1."""

    def _cli(self, *extra, out="cli.enc"):
        argv = ["encrypt", "-i", self.src, "-o", self._out(out), "--algorithm", "aes-gcm", *extra]
        return self._out(out), _run_cli(argv, {"OPENSSL_ENCRYPT_PASSWORD": PASSWORD.decode()})

    @staticmethod
    def _cli_meta(path):
        # the CLI's default container is not the bare base64 header `_meta` parses
        return crypt_core.extract_file_metadata(path)["metadata"]

    def test_enable_scrypt_without_rounds_records_one(self):
        out, (code, _o, err) = self._cli(
            "--enable-scrypt",
            "--scrypt-n",
            "64",
            "--scrypt-r",
            "1",
            "--scrypt-p",
            "1",
            "--sha256-rounds",
            "2",
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(_kdf_entry(self._cli_meta(out), "scrypt")["rounds"], 1)
        self.assertEqual(self._roundtrip(out), PLAINTEXT)

    def test_kdf_rounds_does_not_inflate_a_single_pass_stage(self):
        out, (code, _o, err) = self._cli(
            "--enable-scrypt",
            "--scrypt-n",
            "64",
            "--scrypt-r",
            "1",
            "--scrypt-p",
            "1",
            "--kdf-rounds",
            "7",
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(_kdf_entry(self._cli_meta(out), "scrypt")["rounds"], 1)

    def test_explicit_scrypt_rounds_above_one_is_refused(self):
        out, (code, _o, err) = self._cli(
            "--scrypt-rounds", "3", "--scrypt-n", "64", "--scrypt-r", "1", "--scrypt-p", "1"
        )
        self.assertNotEqual(code, 0)
        self.assertIn("--scrypt-rounds", err)
        self.assertIn("gitlab#337", err)
        self.assertFalse(os.path.exists(out))

    def test_explicit_balloon_rounds_above_one_is_refused(self):
        out, (code, _o, err) = self._cli("--balloon-rounds", "2")
        self.assertNotEqual(code, 0)
        self.assertIn("--balloon-rounds", err)
        self.assertFalse(os.path.exists(out))

    def test_sequential_cli_still_takes_explicit_rounds(self):
        out, (code, _o, err) = self._cli(
            "--use-xor-composition",
            "--scrypt-rounds",
            "3",
            "--scrypt-n",
            "64",
            "--scrypt-r",
            "1",
            "--scrypt-p",
            "1",
            out="seq-cli.enc",
        )
        self.assertEqual(code, 0, err)
        meta = self._cli_meta(out)
        self.assertEqual((meta["format_version"], meta["xor_mode"]), (13, "sequential"))
        self.assertEqual(_kdf_entry(meta, "scrypt")["rounds"], 3)

    def test_template_rounds_survive_for_the_sequential_chain(self):
        """Templates keep their loop counts; only the independent path records one pass."""
        import argparse

        def paranoid():
            return crypt_cli.get_template_config(crypt_cli.SecurityTemplate.PARANOID)["hash_config"]

        cfg = paranoid()
        self.assertEqual((cfg["scrypt"]["rounds"], cfg["balloon"]["rounds"]), (100, 5))

        independent = argparse.Namespace(action="encrypt", use_xor_composition=False)
        crypt_cli._record_single_pass_template_rounds(cfg, independent)
        self.assertEqual((cfg["scrypt"]["rounds"], cfg["balloon"]["rounds"]), (1, 1))
        self.assertEqual(cfg["argon2"]["rounds"], 200, "argon2 rounds are a real loop")
        crypt_core._reject_unapplied_kdf_rounds(cfg, 14, None)  # must not raise

        for args in (
            argparse.Namespace(action="encrypt", use_xor_composition=True),
            argparse.Namespace(action="encrypt", use_xor_composition=False, for_identity=["bob"]),
        ):
            with self.subTest(args=args):
                cfg = paranoid()
                crypt_cli._record_single_pass_template_rounds(cfg, args)
                self.assertEqual((cfg["scrypt"]["rounds"], cfg["balloon"]["rounds"]), (100, 5))

    def test_shipped_template_files_keep_their_rounds(self):
        tdir = os.path.join(os.path.dirname(HERE), "templates")
        with open(os.path.join(tdir, "paranoid.json")) as fh:
            cfg = json.load(fh)["hash_config"]
        self.assertEqual(
            (cfg["scrypt"]["rounds"], cfg["balloon"]["rounds"], cfg["hkdf"]["rounds"]), (100, 5, 50)
        )

    def test_topology_helper(self):
        import argparse

        ns = argparse.Namespace
        self.assertTrue(crypt_cli._cli_single_pass_kdf_rounds(ns(action="encrypt")))
        self.assertFalse(
            crypt_cli._cli_single_pass_kdf_rounds(ns(action="encrypt", use_xor_composition=True))
        )
        self.assertFalse(
            crypt_cli._cli_single_pass_kdf_rounds(ns(action="encrypt", for_identity=["bob"]))
        )
        # encrypt --keystore always writes the latest (independent) format
        self.assertTrue(
            crypt_cli._cli_single_pass_kdf_rounds(
                ns(action="encrypt", use_xor_composition=True, keystore="ks.json")
            )
        )
        # ... but `--for` is dispatched first and derives on the sequential chain
        self.assertFalse(
            crypt_cli._cli_single_pass_kdf_rounds(
                ns(action="encrypt", for_identity=["bob"], keystore="ks.json")
            )
        )
        # rekey: anything but a regular file is never opened for its header
        with mock.patch.object(
            crypt_core, "extract_file_metadata", side_effect=AssertionError("header read")
        ) as read:
            for source in (self.tmp, self._out("missing"), None):
                with self.subTest(source=source):
                    self.assertTrue(
                        crypt_cli._cli_single_pass_kdf_rounds(ns(action="rekey", input=source))
                    )
        read.assert_not_called()
        # a disabled template entry is left alone (no claim)
        quick = crypt_cli.get_template_config(crypt_cli.SecurityTemplate.QUICK)["hash_config"]
        crypt_cli._record_single_pass_template_rounds(quick, ns(action="encrypt", quiet=True))
        self.assertEqual(
            quick["scrypt"], {"enabled": False, "n": 128, "r": 8, "p": 1, "rounds": 1000}
        )
        # rekey: an unreadable source stays strict (the rekey itself will fail)
        self.assertTrue(
            crypt_cli._cli_single_pass_kdf_rounds(ns(action="rekey", input=self._out("missing")))
        )


class TestCliCallSites(_Tmp):
    """What the CLI hands to encrypt_file / rekey_file, per target topology."""

    ENV = {"OPENSSL_ENCRYPT_PASSWORD": PASSWORD.decode()}
    NEW_PW = "Rekey-337-New-Password-Strong!"

    def _captured_encrypt(self, *extra):
        with mock.patch.object(crypt_cli, "encrypt_file", return_value=True) as enc:
            code, _o, err = _run_cli(
                ["encrypt", "-i", self.src, "-o", self._out("t.enc"), *extra], self.ENV
            )
        self.assertEqual(code, 0, err)
        self.assertEqual(enc.call_count, 1, err)
        return enc.call_args.kwargs.get("hash_config") or enc.call_args.args[3], err

    def test_paranoid_records_one_pass_on_the_default_topology(self):
        cfg, err = self._captured_encrypt("--paranoid")
        self.assertEqual((cfg["scrypt"]["rounds"], cfg["balloon"]["rounds"]), (1, 1))
        self.assertEqual(cfg["argon2"]["rounds"], 200)
        self.assertIn("template scrypt rounds 100 recorded as 1", err)

    def test_paranoid_keeps_its_loops_on_the_sequential_chain(self):
        cfg, err = self._captured_encrypt("--paranoid", "--use-xor-composition")
        self.assertEqual((cfg["scrypt"]["rounds"], cfg["balloon"]["rounds"]), (100, 5))
        self.assertNotIn("recorded as 1", err)

    def test_template_file_records_one_pass_on_the_default_topology(self):
        cfg, _err = self._captured_encrypt("--template", "paranoid")
        self.assertEqual(
            (cfg["scrypt"]["rounds"], cfg["balloon"]["rounds"], cfg["hkdf"]["rounds"]), (1, 1, 1)
        )

    def test_template_file_keeps_its_loops_on_the_sequential_chain(self):
        cfg, _err = self._captured_encrypt("--template", "paranoid", "--use-xor-composition")
        self.assertEqual(
            (cfg["scrypt"]["rounds"], cfg["balloon"]["rounds"], cfg["hkdf"]["rounds"]), (100, 5, 50)
        )

    def _source(self, format_version):
        path = self._out(f"src-v{format_version}.enc")
        encrypt_file(
            self.src,
            path,
            PASSWORD,
            hash_config={"sha256": 2, "scrypt": _scrypt(1)},
            algorithm=EncryptionAlgorithm.AES_GCM,
            format_version=format_version,
            quiet=True,
        )
        return path

    def _rekey(self, source, *extra):
        with mock.patch.object(crypt_core, "rekey_file", return_value=True) as rk:
            code, _o, err = _run_cli(
                ["rekey", "-i", source, "--rekey-password", self.NEW_PW, *extra], self.ENV
            )
        return code, err, rk

    SCRYPT = ("--scrypt-n", "64", "--scrypt-r", "1", "--scrypt-p", "1")

    def test_rekey_of_a_sequential_file_keeps_the_implicit_ten_rounds(self):
        code, err, rk = self._rekey(self._source(9), "--enable-scrypt", *self.SCRYPT)
        self.assertEqual(code, 0, err)
        self.assertEqual(rk.call_args.kwargs["hash_config"]["scrypt"]["rounds"], 10)
        self.assertIsNone(rk.call_args.kwargs["new_format_version"])

    def test_rekey_of_a_sequential_file_keeps_template_and_explicit_rounds(self):
        code, err, rk = self._rekey(self._source(9), "--template", "paranoid")
        self.assertEqual(code, 0, err)
        cfg = rk.call_args.kwargs["hash_config"]
        self.assertEqual((cfg["scrypt"]["rounds"], cfg["balloon"]["rounds"]), (100, 5))
        code, err, rk = self._rekey(self._source(9), "--scrypt-rounds", "3", *self.SCRYPT)
        self.assertEqual(code, 0, err)
        self.assertEqual(rk.call_args.kwargs["hash_config"]["scrypt"]["rounds"], 3)

    def test_rekey_of_an_independent_file_records_one_pass(self):
        src = self._source(14)
        code, err, rk = self._rekey(src, "--enable-scrypt", *self.SCRYPT)
        self.assertEqual(code, 0, err)
        self.assertEqual(rk.call_args.kwargs["hash_config"]["scrypt"]["rounds"], 1)
        code, err, rk = self._rekey(src, "--template", "paranoid")
        self.assertEqual(code, 0, err)
        cfg = rk.call_args.kwargs["hash_config"]
        self.assertEqual((cfg["scrypt"]["rounds"], cfg["balloon"]["rounds"]), (1, 1))

    def test_rekey_of_an_independent_file_refuses_explicit_rounds_before_decrypting(self):
        code, err, rk = self._rekey(self._source(14), "--scrypt-rounds", "3", *self.SCRYPT)
        self.assertNotEqual(code, 0)
        self.assertIn("--scrypt-rounds", err)
        rk.assert_not_called()

    def test_rekey_with_use_xor_composition_targets_the_sequential_format_13(self):
        """gitlab#387: the flag asks rekey_file for format 13 on the SEQUENTIAL chain."""
        code, err, rk = self._rekey(
            self._source(9), "--use-xor-composition", "--enable-scrypt", *self.SCRYPT
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(rk.call_args.kwargs["new_format_version"], 13)
        self.assertEqual(rk.call_args.kwargs["xor_mode"], "sequential")
        self.assertIs(rk.call_args.kwargs["expect_independent"], False)
        self.assertEqual(rk.call_args.kwargs["hash_config"]["scrypt"]["rounds"], 10)


class TestRekeyTargetTopology(_Tmp):
    """The CLI's pre-flight decision and rekey_file share one format resolution."""

    def test_inherited_format_resolution(self):
        resolve = crypt_core._rekey_inherited_format_version
        latest = crypt_core.LATEST_STABLE_FORMAT_VERSION
        self.assertEqual(
            [resolve(v) for v in (1, 6, 7, 8, 9, 10, 11, 13, 14)],
            [latest, latest, 7, 9, 9, 9, 11, 13, 14],
        )

    def test_helper_reads_the_member_rekey_file_reads(self):
        """A header without format_version is reported as 1 at the top level -> latest format."""
        import argparse

        cases = ((1, True), (7, False), (8, False), (9, False), (10, False), (11, True), (14, True))
        for version, independent in cases:
            with self.subTest(version=version):
                args = argparse.Namespace(action="rekey", input=self.src)
                with mock.patch.object(
                    crypt_core,
                    "extract_file_metadata",
                    return_value={"format_version": version, "metadata": {}},
                ):
                    self.assertIs(crypt_cli._cli_single_pass_kdf_rounds(args), independent)

    def _rekey_for_real(self, format_version):
        src = self._out(f"real-v{format_version}.enc")
        encrypt_file(
            self.src,
            src,
            PASSWORD,
            hash_config={"sha256": 2, "scrypt": _scrypt(1)},
            algorithm=EncryptionAlgorithm.AES_GCM,
            format_version=format_version,
            quiet=True,
        )
        out = self._out(f"rekeyed-v{format_version}.enc")
        new_pw = "Rekey-337-New-Password-Strong!"
        code, _o, err = _run_cli(
            [
                "rekey",
                "-i",
                src,
                "-o",
                out,
                "--rekey-password",
                new_pw,
                "--enable-scrypt",
                "--scrypt-n",
                "64",
                "--scrypt-r",
                "1",
                "--scrypt-p",
                "1",
            ],
            {"OPENSSL_ENCRYPT_PASSWORD": PASSWORD.decode()},
        )
        self.assertEqual(code, 0, err)
        info = crypt_core.extract_file_metadata(out)
        dec = out + ".dec"
        decrypt_file(out, dec, new_pw.encode(), quiet=True)
        with open(dec, "rb") as fh:
            self.assertEqual(fh.read(), PLAINTEXT)
        return info

    def test_real_rekey_of_a_sequential_file_runs_and_records_ten_rounds(self):
        info = self._rekey_for_real(9)
        self.assertEqual(info["format_version"], 9)
        self.assertEqual(_kdf_entry(info["metadata"], "scrypt")["rounds"], 10)

    def test_real_rekey_of_an_independent_file_records_one_pass(self):
        info = self._rekey_for_real(14)
        self.assertEqual(info["format_version"], 14)
        self.assertEqual(_kdf_entry(info["metadata"], "scrypt")["rounds"], 1)


class TestUsbManifestDoesNotFallBack(_Tmp):
    """create-usb: a refused configuration must not reach the hash-only fallback."""

    def test_manifest_with_claimed_rounds_is_refused_not_downgraded(self):
        from pathlib import Path

        from openssl_encrypt.modules.portable_media import usb_creator

        root = Path(self.tmp) / "portable"
        root.mkdir()
        (root / "tool.py").write_text("print('x')\n")
        creator = usb_creator.USBDriveCreator()
        with mock.patch.object(creator, "_derive_encryption_key") as fallback:
            result = creator._create_hash_manifest(
                root, "Usb-337-Master-Password!", {"sha256": 2, "scrypt": _scrypt(5)}
            )
        self.assertFalse(result.get("created"), result)
        self.assertIn("--scrypt-rounds", result.get("error", ""))
        fallback.assert_not_called()
        self.assertFalse((root / "hash_manifest.enc").exists())

    def test_create_usb_command_refuses_before_any_work(self):
        import argparse

        from openssl_encrypt.modules import keystore_cli

        args = argparse.Namespace(
            password="Usb-337-Master-Password!",
            password_file=None,
            usb_path=self._out("usb"),
            security_profile="standard",
            scrypt_rounds=5,
            enable_scrypt=True,
        )
        err = io.StringIO()
        with mock.patch.object(keystore_cli, "USB_AVAILABLE", True), mock.patch.object(
            keystore_cli, "_build_hash_config_from_args", return_value={"scrypt": _scrypt(5)}
        ), mock.patch.object(keystore_cli, "create_portable_usb", create=True) as create:
            with contextlib.redirect_stderr(err):
                code = keystore_cli.handle_create_usb_command(args)
        self.assertEqual(code, 1)
        self.assertIn("--scrypt-rounds", err.getvalue())
        create.assert_not_called()


class TestReconstructionRecordsOnePass(unittest.TestCase):
    """`info` reconstruction emits --scrypt-rounds 1 (+ note) for independent files."""

    def test_independent_file_with_rounds_ten(self):
        meta = {
            "format_version": 14,
            "xor_mode": "independent",
            "derivation_config": {
                "kdf_config": {"scrypt": _scrypt(10)},
                "hash_config": {"sha256": {"rounds": 2}},
            },
        }
        out = _reconstruct_cli_from_metadata(meta)
        self.assertIn("--scrypt-rounds 1", out)
        self.assertNotIn("--scrypt-rounds 10", out)
        self.assertIn("recorded scrypt rounds 10", out)
        self.assertIn("gitlab#337", out)
        # the note is a shell comment and must come AFTER every flag line
        lines = out.split(" \\\n")
        first_comment = next(i for i, l in enumerate(lines) if l.lstrip().startswith("#"))
        self.assertTrue(all(l.lstrip().startswith("#") for l in lines[first_comment:]), out)
        self.assertIn("--sha256-rounds 2", out)

    def test_sequential_file_keeps_its_rounds(self):
        meta = {
            "format_version": 13,
            "xor_mode": "sequential",
            "derivation_config": {"kdf_config": {"scrypt": _scrypt(3)}},
        }
        out = _reconstruct_cli_from_metadata(meta)
        self.assertIn("--scrypt-rounds 3", out)
        self.assertNotIn("gitlab#337", out)
        # without this flag the command would select the independent path and
        # be refused for rounds 3
        self.assertIn("--use-xor-composition", out)

    def test_older_sequential_file_with_looped_rounds_gets_the_flag(self):
        meta = {"format_version": 9, "derivation_config": {"kdf_config": {"scrypt": _scrypt(10)}}}
        out = _reconstruct_cli_from_metadata(meta)
        self.assertIn("--scrypt-rounds 10", out)
        self.assertIn("--use-xor-composition", out)

    def test_independent_file_does_not_get_the_sequential_flag(self):
        meta = {
            "format_version": 13,
            "xor_mode": "independent",
            "derivation_config": {"kdf_config": {"scrypt": _scrypt(1)}},
        }
        self.assertNotIn("--use-xor-composition", _reconstruct_cli_from_metadata(meta))

    def test_independent_rounds_one_has_no_note(self):
        meta = {"format_version": 14, "derivation_config": {"kdf_config": {"balloon": _balloon(1)}}}
        out = _reconstruct_cli_from_metadata(meta)
        self.assertIn("--balloon-rounds 1", out)
        self.assertNotIn("#", out)


if __name__ == "__main__":
    unittest.main()
