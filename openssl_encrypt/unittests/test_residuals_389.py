#!/usr/bin/env python3
"""Residuals of gitlab#387 (gitlab#389).

1. The envelope fast-path rekey re-wraps the DEK and used to copy the
   source's KDF configuration unchanged - including scrypt / balloon / hkdf
   ``rounds`` above 1 and an hkdf ``algorithm`` other than sha256 that the
   independent-XOR path never applied (writer rules W-14a / W-14b). The new
   header now records what the new KEK is derived with.
2. ``create_portable_usb`` validates the KDF configuration before it writes
   anything, and a drive whose hash manifest could not be created is a
   failure, like a drive whose integrity file could not be created.
3. The manifest and its instructions are never written through a symbolic
   link planted on the drive.
4. The reconstructed command for a sequential file recording an hkdf hash
   the chain does not implement shows sha256 (what ran), not the name.
"""

import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from openssl_encrypt.modules import crypt_core
from openssl_encrypt.modules.crypt_core import (
    EncryptionAlgorithm,
    _reconstruct_cli_from_metadata,
    decrypt_file,
    encrypt_file,
    rekey_file,
)

PASSWORD = b"Residuals-389-Strong-Password!"
NEW_PASSWORD = b"Residuals-389-New-Password-Strong!"
USB_PASSWORD = "Usb-389-Master-Password!"
PLAINTEXT = b"gitlab#389: a rekeyed header records what its key was derived with\n"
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


def _hkdf(algorithm, rounds=1):
    return {
        "enabled": True,
        "rounds": rounds,
        "info": "openssl_encrypt_hkdf",
        "algorithm": algorithm,
    }


class _Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.src = os.path.join(self.tmp, "plain.txt")
        with open(self.src, "wb") as fh:
            fh.write(PLAINTEXT)

    def _out(self, name):
        return os.path.join(self.tmp, name)

    def _kdf(self, path):
        meta = crypt_core.extract_file_metadata(path)["metadata"]
        return meta["derivation_config"]["kdf_config"]

    def _plain(self, path, password):
        dec = path + ".dec"
        decrypt_file(path, dec, password, quiet=True)
        with open(dec, "rb") as fh:
            return fh.read()

    def _envelope(self, name, hash_config, **kw):
        path = self._out(name)
        encrypt_file(
            self.src,
            path,
            PASSWORD,
            hash_config=hash_config,
            algorithm=EncryptionAlgorithm.AES_GCM,
            envelope=True,
            quiet=True,
            _test_only_allow_unapplied_kdf_params=True,
            **kw,
        )
        return path

    def _fast_rekey(self, source, target):
        with mock.patch.object(
            crypt_core, "_rekey_envelope_fast", wraps=crypt_core._rekey_envelope_fast
        ) as fast:
            rekey_file(source, target, PASSWORD, NEW_PASSWORD, quiet=True)
        fast.assert_called_once()
        return target


class TestEnvelopeFastPathRecordsWhatRan(_Tmp):
    def _legacy_independent(self):
        return self._envelope(
            "legacy.enc",
            {
                "sha256": 2,
                "argon2": dict(TINY_ARGON2),
                "scrypt": _scrypt(10),
                "hkdf": _hkdf("sha512", rounds=7),
            },
        )

    def test_source_fixture_really_carries_the_claims(self):
        kdf = self._kdf(self._legacy_independent())
        self.assertEqual(kdf["scrypt"]["rounds"], 10)
        self.assertEqual(kdf["hkdf"]["rounds"], 7)
        self.assertEqual(kdf["hkdf"]["algorithm"], "sha512")

    def test_unapplied_rounds_and_hash_are_not_copied(self):
        source = self._legacy_independent()
        target = self._fast_rekey(source, self._out("rekeyed.enc"))
        kdf = self._kdf(target)
        self.assertEqual(kdf["scrypt"]["rounds"], 1)
        self.assertEqual(kdf["hkdf"]["rounds"], 1)
        self.assertEqual(kdf["hkdf"]["algorithm"], "sha256")
        # the cost parameters that DO apply are kept
        self.assertEqual(kdf["scrypt"]["n"], 64)
        self.assertEqual(kdf["argon2"]["memory_cost"], 8192)
        self.assertEqual(self._plain(target, NEW_PASSWORD), PLAINTEXT)

    def test_rekeyed_header_passes_the_writer_gate(self):
        target = self._fast_rekey(self._legacy_independent(), self._out("rekeyed.enc"))
        meta = crypt_core.extract_file_metadata(target)["metadata"]
        crypt_core._reject_unapplied_kdf_parameters(
            {"derivation_config": meta["derivation_config"], **self._kdf(target)},
            meta["format_version"],
            meta.get("xor_mode"),
        )

    def test_in_place_rekey_is_normalised_too(self):
        source = self._legacy_independent()
        with mock.patch.object(
            crypt_core, "_rekey_envelope_fast", wraps=crypt_core._rekey_envelope_fast
        ) as fast:
            rekey_file(source, None, PASSWORD, NEW_PASSWORD, quiet=True)
        fast.assert_called_once()
        self.assertEqual(self._kdf(source)["scrypt"]["rounds"], 1)
        self.assertEqual(self._plain(source, NEW_PASSWORD), PLAINTEXT)

    def test_disabled_stage_is_left_alone(self):
        source = self._envelope(
            "disabled.enc",
            {
                "sha256": 2,
                "argon2": dict(TINY_ARGON2),
                "scrypt": {"enabled": False, "n": 64, "r": 1, "p": 1, "rounds": 10},
            },
        )
        before = self._kdf(source)["scrypt"]
        target = self._fast_rekey(source, self._out("disabled-rekeyed.enc"))
        self.assertEqual(self._kdf(target)["scrypt"], before)

    def test_truthful_header_is_copied_unchanged(self):
        source = self._envelope("clean.enc", {"sha256": 2, "scrypt": _scrypt(1)})
        before = self._kdf(source)
        target = self._fast_rekey(source, self._out("clean-rekeyed.enc"))
        after = self._kdf(target)
        # 1.4.x marks a re-derived KEK's flag variant (gitlab#289); not a KDF member
        before.pop("kdf_flag_variant", None)
        after.pop("kdf_flag_variant", None)
        self.assertEqual(after, before)
        self.assertEqual(self._plain(target, NEW_PASSWORD), PLAINTEXT)

    def test_sequential_rounds_are_real_and_kept(self):
        """On the sequential chain the value is a round loop - never lowered."""
        source = self._envelope(
            "seq.enc",
            {"sha256": 2, "scrypt": _scrypt(3)},
            format_version=13,
            xor_mode="sequential",
        )
        target = self._fast_rekey(source, self._out("seq-rekeyed.enc"))
        self.assertEqual(self._kdf(target)["scrypt"]["rounds"], 3)
        self.assertEqual(self._plain(target, NEW_PASSWORD), PLAINTEXT)

    def test_sequential_hkdf_hash_is_read_and_kept(self):
        """The sequential chain reads the member; rewriting it would change the key."""
        source = self._envelope(
            "seq-hkdf.enc",
            {"sha256": 2, "argon2": dict(TINY_ARGON2), "hkdf": _hkdf("sha512")},
            format_version=13,
            xor_mode="sequential",
        )
        before = self._kdf(source)["hkdf"]
        self.assertEqual(before["algorithm"], "sha512")
        target = self._fast_rekey(source, self._out("seq-hkdf-rekeyed.enc"))
        self.assertEqual(self._kdf(target)["hkdf"], before)
        self.assertEqual(self._plain(target, NEW_PASSWORD), PLAINTEXT)

    def test_other_independent_formats_and_balloon(self):
        """Format 11 is independent whatever xor_mode says; 13 when it says so.

        (Format 12 routes like 11 but needs a streaming section to be written.)
        """
        config = {
            "sha256": 2,
            "argon2": dict(TINY_ARGON2),
            "scrypt": _scrypt(4),
            "balloon": {
                "enabled": True,
                "time_cost": 1,
                "space_cost": 16,
                "parallelism": 1,
                "rounds": 5,
            },
        }
        for version, mode in ((11, None), (13, "independent")):
            with self.subTest(format_version=version):
                kw = {"format_version": version}
                if mode:
                    kw["xor_mode"] = mode
                source = self._envelope(f"v{version}.enc", config, **kw)
                self.assertEqual(self._kdf(source)["balloon"]["rounds"], 5)
                target = self._fast_rekey(source, self._out(f"v{version}-rekeyed.enc"))
                kdf = self._kdf(target)
                self.assertEqual(kdf["scrypt"]["rounds"], 1)
                self.assertEqual(kdf["balloon"]["rounds"], 1)
                self.assertEqual(kdf["balloon"]["space_cost"], 16)
                self.assertEqual(self._plain(target, NEW_PASSWORD), PLAINTEXT)

    def test_notice_is_printed_unless_quiet(self):
        source = self._legacy_independent()
        with mock.patch.object(crypt_core, "eprint") as eprint:
            rekey_file(source, self._out("noisy.enc"), PASSWORD, NEW_PASSWORD, quiet=False)
        text = "\n".join(str(call.args[0]) for call in eprint.call_args_list if call.args)
        self.assertIn("scrypt rounds", text)
        self.assertIn("hkdf algorithm", text)
        self.assertNotIn("sha512", text)  # the recorded name is not echoed

    def test_hostile_recorded_values_do_not_break_the_rekey(self):
        """A tampered header may carry any JSON there; nothing of it is echoed."""
        source = self._legacy_independent()
        with open(source, "rb") as fh:
            meta_b64, _, payload = fh.read().partition(b":")
        import base64
        import json

        meta = json.loads(base64.b64decode(meta_b64))
        kdf = meta["derivation_config"]["kdf_config"]
        # Values the writer gate refuses. Since gitlab#392 the cost estimator
        # refuses a rounds that is no integer too, so the rekey of such a
        # header needs the caller's explicit --allow-high-kdf-cost.
        kdf["scrypt"]["rounds"] = 10.0
        kdf["hkdf"]["rounds"] = True
        kdf["hkdf"]["algorithm"] = "sha512\n\x1b[2J$(id)"
        with open(source, "wb") as fh:
            fh.write(base64.b64encode(json.dumps(meta).encode()) + b":" + payload)
        with mock.patch.object(crypt_core, "eprint") as eprint:
            with self.assertRaises(Exception) as refused:
                rekey_file(source, self._out("refused.enc"), PASSWORD, NEW_PASSWORD, quiet=False)
            self.assertIn("--allow-high-kdf-cost", str(refused.exception))
            self.assertFalse(os.path.exists(self._out("refused.enc")))
            rekey_file(
                source,
                self._out("hostile.enc"),
                PASSWORD,
                NEW_PASSWORD,
                quiet=False,
                allow_high_kdf_cost=True,
            )
        text = "\n".join(str(call.args[0]) for call in eprint.call_args_list if call.args)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("$(id)", text)
        kdf = self._kdf(self._out("hostile.enc"))
        self.assertEqual(kdf["scrypt"]["rounds"], 1)
        self.assertEqual(kdf["hkdf"]["rounds"], 1)
        self.assertEqual(kdf["hkdf"]["algorithm"], "sha256")
        self.assertEqual(self._plain(self._out("hostile.enc"), NEW_PASSWORD), PLAINTEXT)


class TestEnvelopeRouting(unittest.TestCase):
    """The shared predicate is the expression the derivation always used."""

    @staticmethod
    def _old(format_version, xor_mode):
        return xor_mode == "independent" or format_version in (11, 12) or format_version >= 14

    def test_table(self):
        for version in (7, 8, 9, 10, 11, 12, 13, 14, 15, 14.0, 11.0, True, float("inf")):
            for mode in (None, "sequential", "independent", "other"):
                with self.subTest(format_version=version, xor_mode=mode):
                    self.assertIs(
                        crypt_core._envelope_routes_independent(version, mode),
                        self._old(version, mode),
                    )

    def test_non_numeric_version_is_not_routed(self):
        for version in (None, "14", [14]):
            with self.assertRaises(TypeError):
                crypt_core._envelope_routes_independent(version, "sequential")
        self.assertTrue(crypt_core._envelope_routes_independent(None, "independent"))


class TestReconstructedCommandSequentialUnknownHash(unittest.TestCase):
    def _meta(self, algorithm):
        return {
            "format_version": 13,
            "xor_mode": "sequential",
            "derivation_config": {"kdf_config": {"hkdf": _hkdf(algorithm)}},
        }

    def test_unknown_name_shows_what_ran(self):
        out = _reconstruct_cli_from_metadata(self._meta("sha3_512"))
        self.assertIn("--hkdf-algorithm sha256", out)
        self.assertNotIn("--hkdf-algorithm sha3_512", out)
        comment = next(line for line in out.split("\n") if "recorded hkdf algorithm" in line)
        self.assertTrue(comment.lstrip().startswith("#"))
        self.assertIn("sha3_512", comment)

    def test_hostile_name_cannot_leave_the_comment(self):
        clean = _reconstruct_cli_from_metadata(self._meta("sha3_512"))
        out = _reconstruct_cli_from_metadata(self._meta("x\nrm -rf $(HOME) `id`"))
        # the hostile name adds no line: its newline never reaches the output
        self.assertEqual(len(out.split("\n")), len(clean.split("\n")))
        for line in out.split("\n"):
            if "rm" in line:
                self.assertTrue(line.lstrip().startswith("#"), line)
        self.assertNotIn("$(", out)
        self.assertNotIn("`", out)

    def test_non_string_name(self):
        out = _reconstruct_cli_from_metadata(self._meta(["sha512"]))
        self.assertIn("--hkdf-algorithm sha256", out)

    def test_implemented_names_are_kept(self):
        for name in ("sha224", "sha256", "sha384", "sha512"):
            out = _reconstruct_cli_from_metadata(self._meta(name))
            self.assertIn(f"--hkdf-algorithm {name}", out)
            self.assertNotIn("recorded hkdf algorithm", out)


class _UsbTmp(unittest.TestCase):
    def setUp(self):
        from openssl_encrypt.modules.portable_media import usb_creator

        self.usb_creator = usb_creator
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.root = self.tmp / "portable"
        self.root.mkdir()
        (self.root / "tool.py").write_text("print('x')\n")
        self.victim = self.tmp / "VICTIM"
        self.victim.write_bytes(b"important original content")
        self.creator = usb_creator.USBDriveCreator()


class TestManifestWritesNeverFollowASymlink(_UsbTmp):
    def _assert_victim_untouched(self):
        self.assertEqual(self.victim.read_bytes(), b"important original content")

    def test_planted_manifest_link_is_not_followed(self):
        os.symlink(self.victim, self.root / "hash_manifest.enc")
        result = self.creator._create_hash_manifest(self.root, USB_PASSWORD, None)
        self._assert_victim_untouched()
        self.assertTrue(result.get("created"), result)
        self.assertFalse((self.root / "hash_manifest.enc").is_symlink())
        self.assertTrue((self.root / "hash_manifest.enc").is_file())

    def test_planted_instructions_link_is_not_followed(self):
        os.symlink(self.victim, self.root / "VERIFY_INTEGRITY.md")
        result = self.creator._create_hash_manifest(self.root, USB_PASSWORD, None)
        self._assert_victim_untouched()
        self.assertTrue(result.get("created"), result)
        self.assertFalse((self.root / "VERIFY_INTEGRITY.md").is_symlink())
        self.assertIn("Hash Manifest", (self.root / "VERIFY_INTEGRITY.md").read_text())

    def test_dangling_links_do_not_create_their_target(self):
        target = self.tmp / "not-there"
        os.symlink(target, self.root / "hash_manifest.enc")
        os.symlink(target, self.root / "VERIFY_INTEGRITY.md")
        self.creator._create_hash_manifest(self.root, USB_PASSWORD, None)
        self.assertFalse(target.exists())

    def test_manifest_still_decrypts(self):
        result = self.creator._create_hash_manifest(self.root, USB_PASSWORD, None)
        self.assertTrue(result.get("created"), result)
        out = self.tmp / "manifest.json"
        decrypt_file(
            str(self.root / "hash_manifest.enc"), str(out), USB_PASSWORD.encode(), quiet=True
        )
        self.assertIn(b"tool.py", out.read_bytes())
        self.assertTrue((self.root / "VERIFY_INTEGRITY.md").is_file())

    def test_failed_move_into_place_leaves_no_temporary_file(self):
        (self.root / "hash_manifest.enc").mkdir()  # the rename cannot replace a directory
        result = self.creator._create_hash_manifest(self.root, USB_PASSWORD, None)
        self.assertFalse(result.get("created"), result)
        leftovers = [p.name for p in self.root.iterdir() if p.name.endswith(".tmp")]
        self.assertEqual(leftovers, [])

    def test_hard_link_target_is_not_overwritten(self):
        os.link(self.victim, self.root / "hash_manifest.enc")
        result = self.creator._create_hash_manifest(self.root, USB_PASSWORD, None)
        self.assertTrue(result.get("created"), result)
        self._assert_victim_untouched()

    def test_no_temporary_file_is_left_on_the_drive(self):
        self.creator._create_hash_manifest(self.root, USB_PASSWORD, None)
        leftovers = [p.name for p in self.root.iterdir() if p.name.endswith(".tmp")]
        self.assertEqual(leftovers, [])


class TestCreatePortableUsbFailsClosed(_UsbTmp):
    def setUp(self):
        super().setUp()
        self.usb = self.tmp / "usb"
        self.usb.mkdir()

    def _create(self, **kw):
        with mock.patch.object(self.creator, "_copy_openssl_encrypt_project", return_value={}):
            return self.creator.create_portable_usb(str(self.usb), USB_PASSWORD, **kw)

    def test_refused_configuration_writes_nothing(self):
        config = {"sha256": 2, "argon2": dict(TINY_ARGON2), "scrypt": _scrypt(10)}
        with self.assertRaises(self.usb_creator.USBCreationError) as ctx:
            self._create(hash_config=config)
        self.assertIn("scrypt", str(ctx.exception))
        self.assertEqual(list(self.usb.iterdir()), [], "drive written before the refusal")

    def test_refused_manifest_configuration_writes_nothing(self):
        config = {"sha256": 2, "argon2": dict(TINY_ARGON2), "hkdf": _hkdf("sha512")}
        with self.assertRaises(self.usb_creator.USBCreationError) as ctx:
            self._create(manifest_password="Manifest-389-Password!", manifest_hash_config=config)
        self.assertIn("hkdf", str(ctx.exception))
        self.assertEqual(list(self.usb.iterdir()), [])

    def test_manifest_failure_is_a_failure(self):
        with mock.patch.object(crypt_core, "encrypt_file", side_effect=RuntimeError("boom")):
            with self.assertRaises(self.usb_creator.USBCreationError) as ctx:
                self._create()
        self.assertIn("hash manifest", str(ctx.exception).lower())
        self.assertIn("boom", str(ctx.exception))
        self.assertIn("--yes", str(ctx.exception))
        portable = self.usb / self.creator.PORTABLE_DIR
        self.assertFalse((portable / "hash_manifest.enc").exists())

    def test_normal_creation_still_succeeds(self):
        result = self._create()
        self.assertTrue(result["success"])
        self.assertTrue(result["manifest"]["created"], result["manifest"])


class TestCreateUsbErrorsAreEscaped(unittest.TestCase):
    """The manifest error used to be printed escaped; as an exception it still is."""

    def test_keystore_cli(self):
        import argparse

        from openssl_encrypt.modules import keystore_cli

        if not keystore_cli.USB_AVAILABLE:
            self.skipTest("portable media module not available")
        args = argparse.Namespace(
            usb_path="/nonexistent-389",
            password=USB_PASSWORD,
            password_file=None,
            security_profile="standard",
            executable=None,
            include_keystore=None,
            enable_logs=False,
        )
        error = keystore_cli.USBCreationError("bad \x1b[2J drive")
        with mock.patch.object(keystore_cli, "create_portable_usb", side_effect=error):
            with mock.patch.object(keystore_cli, "_build_hash_config_from_args", return_value=None):
                with mock.patch.object(keystore_cli.getpass, "getpass", return_value=USB_PASSWORD):
                    with mock.patch.object(keystore_cli, "eprint") as eprint:
                        code = keystore_cli.handle_create_usb_command(args)
        self.assertEqual(code, 1)
        text = "\n".join(str(c.args[0]) for c in eprint.call_args_list if c.args)
        self.assertIn("bad", text)
        self.assertNotIn("\x1b", text)


if __name__ == "__main__":
    unittest.main()
