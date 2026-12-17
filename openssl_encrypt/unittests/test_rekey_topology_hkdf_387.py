#!/usr/bin/env python3
"""Rekey writes the topology it was asked for; the independent hkdf hash is recorded truthfully.

gitlab#387, follow-ups of gitlab#337:

1. ``rekey --use-xor-composition`` mapped to format 13 WITHOUT a sequential
   ``xor_mode``, which ``encrypt_file`` writes on the independent path - the
   flag never produced the sequential chain, and a sequential format 13
   source rekeyed without flags silently became independent. ``rekey_file``
   now resolves version and mode together (``_rekey_target``).
2. On the independent path the hkdf stage is always HKDF-SHA256, but
   ``hkdf.algorithm`` (``--hkdf-algorithm``, sha512 in the paranoid template)
   was recorded in the file as if it had been used. New independent-path
   encryption refuses another value; the CLI records sha256 for templates.
3. The CLI prepares the KDF configuration from a pre-flight read of the
   source header; ``rekey_file(expect_independent=...)`` refuses to write the
   other topology if the source changed in between.
4. create-usb never falls back to a manifest under a key derived from the
   hash stages alone.
"""

import argparse
import base64
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from openssl_encrypt.modules import crypt_cli, crypt_core
from openssl_encrypt.modules.crypt_core import (
    EncryptionAlgorithm,
    _reconstruct_cli_from_metadata,
    _rekey_target,
    decrypt_file,
    encrypt_file,
    rekey_file,
)

PASSWORD = b"Rekey-Topology-387-Strong-Pw!"
NEW_PASSWORD = "Rekey-387-New-Password-Strong!"
PLAINTEXT = b"gitlab#387: the topology asked for is the topology written\n"
TINY_ARGON2 = {
    "enabled": True,
    "time_cost": 1,
    "memory_cost": 8192,
    "parallelism": 1,
    "hash_len": 32,
    "type": 2,
    "rounds": 1,
}
SCRYPT_FLAGS = ("--scrypt-n", "64", "--scrypt-r", "1", "--scrypt-p", "1")


def _scrypt(rounds):
    return {"enabled": True, "n": 64, "r": 1, "p": 1, "rounds": rounds}


def _hkdf(algorithm):
    cfg = {"enabled": True, "rounds": 1, "info": "openssl_encrypt_hkdf"}
    if algorithm is not None:
        cfg["algorithm"] = algorithm
    return cfg


def _hkdf_config(algorithm):
    """hkdf paired with a tiny argon2 (HKDF as the only KDF is refused)."""
    return {"sha256": 2, "argon2": dict(TINY_ARGON2), "hkdf": _hkdf(algorithm)}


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
    ENV = {"OPENSSL_ENCRYPT_PASSWORD": PASSWORD.decode()}

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.src = os.path.join(self.tmp, "plain.txt")
        with open(self.src, "wb") as fh:
            fh.write(PLAINTEXT)

    def _out(self, name):
        return os.path.join(self.tmp, name)

    def _source(self, format_version, xor_mode=None, name=None):
        path = self._out(name or f"src-v{format_version}-{xor_mode}.enc")
        kw = {"format_version": format_version}
        if xor_mode:
            kw["xor_mode"] = xor_mode
        encrypt_file(
            self.src,
            path,
            PASSWORD,
            hash_config={"sha256": 2, "scrypt": _scrypt(1)},
            algorithm=EncryptionAlgorithm.AES_GCM,
            quiet=True,
            **kw,
        )
        return path

    def _topology(self, path):
        info = crypt_core.extract_file_metadata(path)
        return info["format_version"], info["metadata"].get("xor_mode")

    def _plain(self, path, password):
        dec = path + ".dec"
        decrypt_file(path, dec, password, quiet=True)
        with open(dec, "rb") as fh:
            return fh.read()


class TestRekeyTarget(unittest.TestCase):
    """One resolution of version + mode for rekey_file and the CLI."""

    def test_table(self):
        latest = crypt_core.LATEST_STABLE_FORMAT_VERSION
        cases = [
            # (source version, source mode, new version, new mode) -> (version, mode)
            ((13, "sequential", None, None), (13, "sequential")),
            ((13, None, None, None), (13, "sequential")),  # decrypt router: no mode = sequential
            ((13, "independent", None, None), (13, "independent")),
            ((14, "independent", None, None), (14, None)),
            ((11, None, None, None), (11, None)),
            ((9, None, None, None), (9, None)),
            ((8, None, None, None), (9, None)),
            ((10, "sequential", None, None), (9, None)),
            ((6, None, None, None), (latest, None)),
            ((14, "independent", 13, "sequential"), (13, "sequential")),  # --use-xor-composition
            ((9, None, latest, None), (latest, None)),  # --independent-xor
            ((13, "sequential", 13, None), (13, None)),  # explicit version, API: as before
        ]
        for args, expected in cases:
            with self.subTest(args=args):
                self.assertEqual(_rekey_target(*args), expected)

    def test_topology_of_each_target(self):
        routes = crypt_core._routes_independent_xor
        self.assertFalse(routes(*_rekey_target(13, "sequential")))
        self.assertFalse(routes(*_rekey_target(13, None)))
        self.assertTrue(routes(*_rekey_target(13, "independent")))
        self.assertFalse(routes(*_rekey_target(14, "independent", 13, "sequential")))
        self.assertTrue(routes(*_rekey_target(9, None, 14, None)))


class TestRekeyWritesTheRequestedTopology(_Tmp):
    """Real rekey runs, files inspected afterwards."""

    def _rekey_cli(self, source, *extra, out="rekeyed.enc"):
        target = self._out(out)
        code, _o, err = _run_cli(
            ["rekey", "-i", source, "-o", target, "--rekey-password", NEW_PASSWORD, *extra],
            self.ENV,
        )
        return code, err, target

    def test_use_xor_composition_writes_the_sequential_chain(self):
        code, err, target = self._rekey_cli(
            self._source(14), "--use-xor-composition", "--enable-scrypt", *SCRYPT_FLAGS
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(self._topology(target), (13, "sequential"))
        meta = crypt_core.extract_file_metadata(target)["metadata"]
        # the implicit fill of the sequential chain: a real 10-round loop
        self.assertEqual(meta["derivation_config"]["kdf_config"]["scrypt"]["rounds"], 10)
        self.assertEqual(self._plain(target, NEW_PASSWORD.encode()), PLAINTEXT)

    def test_sequential_format_13_source_stays_sequential(self):
        source = self._source(13, "sequential")
        self.assertEqual(self._topology(source), (13, "sequential"))
        code, err, target = self._rekey_cli(source, "--scrypt-rounds", "3", *SCRYPT_FLAGS)
        self.assertEqual(code, 0, err)
        self.assertEqual(self._topology(target), (13, "sequential"))
        meta = crypt_core.extract_file_metadata(target)["metadata"]
        self.assertEqual(meta["derivation_config"]["kdf_config"]["scrypt"]["rounds"], 3)
        self.assertEqual(self._plain(target, NEW_PASSWORD.encode()), PLAINTEXT)

    def test_independent_format_13_source_stays_independent(self):
        source = self._source(13, "independent")
        code, err, target = self._rekey_cli(source, "--enable-scrypt", *SCRYPT_FLAGS)
        self.assertEqual(code, 0, err)
        self.assertEqual(self._topology(target), (13, "independent"))
        meta = crypt_core.extract_file_metadata(target)["metadata"]
        self.assertEqual(meta["derivation_config"]["kdf_config"]["scrypt"]["rounds"], 1)

    def test_api_default_for_an_explicit_version_is_unchanged(self):
        """rekey_file(new_format_version=13) without a mode still writes independent."""
        target = self._out("api13.enc")
        rekey_file(
            self._source(14),
            target,
            PASSWORD,
            NEW_PASSWORD.encode(),
            new_format_version=13,
            hash_config={"sha256": 2, "scrypt": _scrypt(1)},
            quiet=True,
        )
        self.assertEqual(self._topology(target), (13, "independent"))

    def test_envelope_fast_path_does_not_swallow_a_requested_mode(self):
        """The DEK re-wrap keeps the source's derivation; an explicit mode needs the full path."""
        source = self._out("env13.enc")
        encrypt_file(
            self.src,
            source,
            PASSWORD,
            hash_config={"sha256": 2, "scrypt": _scrypt(1)},
            algorithm=EncryptionAlgorithm.AES_GCM,
            format_version=13,
            xor_mode="independent",
            envelope=True,
            quiet=True,
        )
        self.assertEqual(self._topology(source), (13, "independent"))
        target = self._out("env13-seq.enc")
        with mock.patch.object(
            crypt_core, "_rekey_envelope_fast", wraps=crypt_core._rekey_envelope_fast
        ) as fast:
            rekey_file(
                source, target, PASSWORD, NEW_PASSWORD.encode(), xor_mode="sequential", quiet=True
            )
        fast.assert_not_called()
        self.assertEqual(self._topology(target), (13, "sequential"))
        self.assertEqual(self._plain(target, NEW_PASSWORD.encode()), PLAINTEXT)
        # without a requested mode the fast path is still taken
        target2 = self._out("env13-fast.enc")
        with mock.patch.object(
            crypt_core, "_rekey_envelope_fast", wraps=crypt_core._rekey_envelope_fast
        ) as fast:
            rekey_file(source, target2, PASSWORD, NEW_PASSWORD.encode(), quiet=True)
        fast.assert_called_once()
        self.assertEqual(self._topology(target2), (13, "independent"))

    def test_unknown_mode_is_refused(self):
        with self.assertRaises(Exception) as ctx:
            rekey_file(
                self._source(14),
                self._out("bad.enc"),
                PASSWORD,
                NEW_PASSWORD.encode(),
                xor_mode="chained",
                quiet=True,
            )
        self.assertIn("xor_mode", str(ctx.exception))
        self.assertFalse(os.path.exists(self._out("bad.enc")))


class TestRekeyIsBoundToThePreflightDecision(_Tmp):
    """expect_independent: the topology the KDF configuration was prepared for."""

    def test_mismatch_is_refused_before_anything_is_written(self):
        for version, mode, expectation in ((9, None, True), (14, None, False)):
            with self.subTest(version=version, expectation=expectation):
                target = self._out(f"mismatch-{version}.enc")
                with mock.patch.object(crypt_core, "decrypt_file") as dec:
                    with self.assertRaises(Exception) as ctx:
                        rekey_file(
                            self._source(version, mode, name=f"m{version}.enc"),
                            target,
                            PASSWORD,
                            NEW_PASSWORD.encode(),
                            expect_independent=expectation,
                            hash_config={"sha256": 2, "scrypt": _scrypt(1)},
                            quiet=True,
                        )
                self.assertIn("prepared for the other one", str(ctx.exception))
                dec.assert_not_called()
                self.assertFalse(os.path.exists(target))

    def test_matching_expectation_proceeds(self):
        target = self._out("match.enc")
        rekey_file(
            self._source(9),
            target,
            PASSWORD,
            NEW_PASSWORD.encode(),
            expect_independent=False,
            hash_config={"sha256": 2, "scrypt": _scrypt(2)},
            quiet=True,
        )
        self.assertEqual(self._topology(target)[0], 9)

    def test_cli_passes_its_decision(self):
        for version, mode, flags, expected in (
            (9, None, (), False),
            (14, None, (), True),
            (13, "sequential", (), False),
            (14, None, ("--use-xor-composition",), False),
        ):
            with self.subTest(version=version, mode=mode, flags=flags):
                source = self._source(version, mode, name=f"c{version}{mode}{len(flags)}.enc")
                with mock.patch.object(crypt_core, "rekey_file", return_value=True) as rk:
                    code, _o, err = _run_cli(
                        [
                            "rekey",
                            "-i",
                            source,
                            "--rekey-password",
                            NEW_PASSWORD,
                            "--enable-scrypt",
                            *SCRYPT_FLAGS,
                            *flags,
                        ],
                        self.ENV,
                    )
                self.assertEqual(code, 0, err)
                self.assertIs(rk.call_args.kwargs["expect_independent"], expected)
                rounds = rk.call_args.kwargs["hash_config"]["scrypt"]["rounds"]
                self.assertEqual(rounds, 1 if expected else 10)


class TestIndependentHkdfHashIsRecordedTruthfully(_Tmp):
    """hkdf.algorithm other than sha256 is refused where HKDF-SHA256 always runs."""

    def test_gate(self):
        gate = crypt_core._reject_unapplied_hkdf_algorithm
        for algorithm in ("sha512", "sha384", "sha224", "SHA256", 256, ""):
            with self.subTest(algorithm=algorithm):
                with self.assertRaises(ValueError) as ctx:
                    gate({"hkdf": _hkdf(algorithm)}, 14, None)
                self.assertIn("--hkdf-algorithm", str(ctx.exception))
                self.assertIn("gitlab#387", str(ctx.exception))
        gate({"hkdf": _hkdf("sha256")}, 14, None)
        gate({"hkdf": _hkdf(None)}, 14, None)
        gate({"hkdf": {"enabled": False, "algorithm": "sha512"}}, 14, None)
        gate({"hkdf": _hkdf("sha512")}, 13, "sequential")  # honoured there
        gate({"hkdf": _hkdf("sha512")}, 9, None)
        for algorithm in ("sha224", "sha256", "sha384", "sha512", None):
            gate({"hkdf": _hkdf(algorithm)}, 13, "sequential")
        # a name the sequential chain does not implement would silently run sha256
        for algorithm in ("sha3-256", "blake2b", "SHA512", 512):
            with self.subTest(sequential=algorithm):
                with self.assertRaises(ValueError) as ctx:
                    gate({"hkdf": _hkdf(algorithm)}, 13, "sequential")
                self.assertIn("sequential", str(ctx.exception))
        with self.assertRaises(ValueError):  # nested shape, and any truthy `enabled`
            gate(
                {
                    "derivation_config": {
                        "kdf_config": {"hkdf": {"enabled": 1, "algorithm": "sha512"}}
                    }
                },
                14,
                None,
            )

    def test_encrypt_file_refuses_and_writes_nothing(self):
        target = self._out("sha512.enc")
        with self.assertRaises(Exception) as ctx:
            encrypt_file(
                self.src,
                target,
                PASSWORD,
                hash_config=_hkdf_config("sha512"),
                algorithm=EncryptionAlgorithm.AES_GCM,
                quiet=True,
            )
        self.assertIn("--hkdf-algorithm", str(ctx.exception))
        self.assertFalse(os.path.exists(target))

    def test_sha256_roundtrips_and_records_sha256(self):
        target = self._out("sha256.enc")
        encrypt_file(
            self.src,
            target,
            PASSWORD,
            hash_config=_hkdf_config("sha256"),
            algorithm=EncryptionAlgorithm.AES_GCM,
            quiet=True,
        )
        meta = crypt_core.extract_file_metadata(target)["metadata"]
        self.assertEqual(meta["derivation_config"]["kdf_config"]["hkdf"]["algorithm"], "sha256")
        self.assertEqual(self._plain(target, PASSWORD), PLAINTEXT)

    def test_sequential_chain_still_honours_the_member(self):
        keys = {}
        for algorithm in ("sha256", "sha512"):
            target = self._out(f"seq-{algorithm}.enc")
            encrypt_file(
                self.src,
                target,
                PASSWORD,
                hash_config=_hkdf_config(algorithm),
                algorithm=EncryptionAlgorithm.AES_GCM,
                format_version=13,
                xor_mode="sequential",
                quiet=True,
            )
            meta = crypt_core.extract_file_metadata(target)["metadata"]
            self.assertEqual(
                meta["derivation_config"]["kdf_config"]["hkdf"]["algorithm"], algorithm
            )
            self.assertEqual(self._plain(target, PASSWORD), PLAINTEXT)
            keys[algorithm] = True
        self.assertEqual(set(keys), {"sha256", "sha512"})

    def test_existing_files_recording_another_hash_still_decrypt(self):
        """Decrypt is untouched: the member was never read on this path."""
        target = self._out("legacy-claim.enc")
        encrypt_file(
            self.src,
            target,
            PASSWORD,
            hash_config=_hkdf_config("sha512"),
            algorithm=EncryptionAlgorithm.AES_GCM,
            quiet=True,
            _test_only_allow_unapplied_kdf_params=True,
        )
        meta = crypt_core.extract_file_metadata(target)["metadata"]
        self.assertEqual(meta["derivation_config"]["kdf_config"]["hkdf"]["algorithm"], "sha512")
        self.assertEqual(self._plain(target, PASSWORD), PLAINTEXT)


class TestCliHkdfHash(_Tmp):
    HKDF = ("--enable-hkdf", "--enable-argon2", "--argon2-memory", "8192", "--argon2-time", "1")

    def _captured(self, *extra):
        self._n = getattr(self, "_n", 0) + 1
        with mock.patch.object(crypt_cli, "encrypt_file", return_value=True) as enc:
            code, _o, err = _run_cli(
                ["encrypt", "-i", self.src, "-o", self._out(f"t{self._n}.enc"), *extra], self.ENV
            )
        return code, err, enc

    def test_explicit_other_hash_is_refused_with_its_reason(self):
        code, err, enc = self._captured(*self.HKDF, "--hkdf-algorithm", "sha512")
        self.assertNotEqual(code, 0)
        self.assertIn("--hkdf-algorithm", err)
        self.assertIn("gitlab#387", err)
        enc.assert_not_called()

    def test_default_and_explicit_sha256_pass(self):
        for extra in ((), ("--hkdf-algorithm", "sha256")):
            with self.subTest(extra=extra):
                code, err, enc = self._captured(*self.HKDF, *extra)
                self.assertEqual(code, 0, err)
                cfg = enc.call_args.kwargs.get("hash_config") or enc.call_args.args[3]
                self.assertEqual(cfg["hkdf"]["algorithm"], "sha256")

    def test_sequential_chain_takes_the_other_hash(self):
        code, err, enc = self._captured(
            *self.HKDF, "--hkdf-algorithm", "sha512", "--use-xor-composition"
        )
        self.assertEqual(code, 0, err)
        cfg = enc.call_args.kwargs.get("hash_config") or enc.call_args.args[3]
        self.assertEqual(cfg["hkdf"]["algorithm"], "sha512")

    def test_template_hash_is_recorded_as_sha256_on_the_independent_path(self):
        code, err, enc = self._captured("--template", "paranoid")
        self.assertEqual(code, 0, err)
        cfg = enc.call_args.kwargs.get("hash_config") or enc.call_args.args[3]
        self.assertTrue(cfg["hkdf"]["enabled"])
        self.assertEqual(cfg["hkdf"]["algorithm"], "sha256")
        self.assertIn("template hkdf algorithm sha512 recorded as sha256", err)

    def test_template_hash_is_kept_on_the_sequential_chain(self):
        code, err, enc = self._captured("--template", "paranoid", "--use-xor-composition")
        self.assertEqual(code, 0, err)
        cfg = enc.call_args.kwargs.get("hash_config") or enc.call_args.args[3]
        self.assertEqual(cfg["hkdf"]["algorithm"], "sha512")
        self.assertNotIn("recorded as sha256", err)

    def test_shipped_template_still_names_sha512(self):
        tdir = Path(crypt_cli.__file__).resolve().parents[1] / "templates"
        with open(tdir / "paranoid.json") as fh:
            self.assertEqual(json.load(fh)["hash_config"]["hkdf"]["algorithm"], "sha512")


class TestReconstruction(unittest.TestCase):
    def test_independent_file_shows_the_hash_that_ran(self):
        meta = {
            "format_version": 14,
            "xor_mode": "independent",
            "derivation_config": {"kdf_config": {"hkdf": _hkdf("sha512")}},
        }
        out = _reconstruct_cli_from_metadata(meta)
        self.assertIn("--hkdf-algorithm sha256", out)
        self.assertNotIn("--hkdf-algorithm sha512", out)
        self.assertIn("recorded hkdf algorithm sha512", out)
        lines = out.split(" \\\n")
        first_comment = next(i for i, line in enumerate(lines) if line.lstrip().startswith("#"))
        self.assertTrue(all(line.lstrip().startswith("#") for line in lines[first_comment:]), out)

    def test_hostile_value_cannot_leave_the_comment(self):
        meta = {
            "format_version": 14,
            "derivation_config": {"kdf_config": {"hkdf": _hkdf("x\n  --shred  $(id)")}},
        }
        out = _reconstruct_cli_from_metadata(meta)
        # every physical line is either a continued flag line or a comment line:
        # nothing recorded in the file may start a line of its own
        for line in out.split("\n"):
            self.assertTrue(
                line.startswith(("openssl_encrypt", "  --", "  #")),
                f"stray line {line!r} in {out!r}",
            )
        comment = next(line for line in out.split("\n") if line.lstrip().startswith("#"))
        self.assertNotIn("$(", comment)
        self.assertIn("recorded hkdf algorithm x?", comment)

    def test_null_member_is_not_printed(self):
        meta = {
            "format_version": 14,
            "derivation_config": {
                "kdf_config": {"hkdf": {"enabled": True, "rounds": 1, "algorithm": None}}
            },
        }
        out = _reconstruct_cli_from_metadata(meta)
        self.assertNotIn("--hkdf-algorithm", out)
        self.assertNotIn("None", out)

    def test_sequential_file_keeps_the_recorded_hash(self):
        meta = {
            "format_version": 13,
            "xor_mode": "sequential",
            "derivation_config": {"kdf_config": {"hkdf": _hkdf("sha512")}},
        }
        out = _reconstruct_cli_from_metadata(meta)
        self.assertIn("--hkdf-algorithm sha512", out)
        self.assertNotIn("gitlab#387", out)


class TestUsbManifestHasNoWeakerFallback(_Tmp):
    def _creator_and_root(self):
        from openssl_encrypt.modules.portable_media import usb_creator

        root = Path(self.tmp) / "portable"
        root.mkdir()
        (root / "tool.py").write_text("print('x')\n")
        return usb_creator.USBDriveCreator(), root

    def test_any_encrypt_failure_leaves_no_manifest(self):
        creator, root = self._creator_and_root()
        with mock.patch.object(crypt_core, "encrypt_file", side_effect=RuntimeError("boom")):
            with mock.patch.object(creator, "_derive_encryption_key") as fallback:
                result = creator._create_hash_manifest(root, "Usb-387-Master-Password!", None)
        self.assertFalse(result.get("created"), result)
        self.assertIn("boom", result.get("error", ""))
        fallback.assert_not_called()
        self.assertFalse((root / "hash_manifest.enc").exists())

    def test_hkdf_hash_claim_is_refused_for_the_manifest(self):
        creator, root = self._creator_and_root()
        result = creator._create_hash_manifest(
            root, "Usb-387-Master-Password!", _hkdf_config("sha512")
        )
        self.assertFalse(result.get("created"), result)
        self.assertIn("--hkdf-algorithm", result.get("error", ""))
        self.assertFalse((root / "hash_manifest.enc").exists())

    def test_failed_recreation_removes_the_previous_manifest(self):
        creator, root = self._creator_and_root()
        first = creator._create_hash_manifest(root, "Usb-387-Master-Password!", None)
        self.assertTrue(first.get("created"), first)
        self.assertTrue((root / "hash_manifest.enc").exists())
        self.assertTrue((root / "VERIFY_INTEGRITY.md").exists())
        with mock.patch.object(crypt_core, "encrypt_file", side_effect=RuntimeError("boom")):
            second = creator._create_hash_manifest(root, "Usb-387-Master-Password!", None)
        self.assertFalse(second.get("created"), second)
        self.assertFalse((root / "hash_manifest.enc").exists(), "stale manifest left behind")
        self.assertFalse((root / "VERIFY_INTEGRITY.md").exists(), "stale instructions left behind")

    def test_manifest_is_still_created_normally(self):
        creator, root = self._creator_and_root()
        result = creator._create_hash_manifest(root, "Usb-387-Master-Password!", None)
        self.assertTrue(result.get("created"), result)
        self.assertTrue((root / "hash_manifest.enc").exists())


if __name__ == "__main__":
    unittest.main()
