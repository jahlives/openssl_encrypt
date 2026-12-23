"""gitlab#355: device binding without the serial, explicit device choice, quiet logs.

``WRITES_DEVICE_TAG`` is the one line-specific fact: the 1.5 line records a
salted Argon2id digest (``hsm_config.device_tag``), the 1.4 line keeps
recording ``hsm_config.device_serial``. Both lines read both forms.
"""

import argparse
import base64
import contextlib
import io
import json
import logging
import os
import shutil
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from openssl_encrypt.modules import crypt_core, hsm_cr_pepper
from openssl_encrypt.modules.crypt_core import EncryptionAlgorithm, decrypt_file, encrypt_file
from openssl_encrypt.modules.crypt_errors import (
    AuthenticationError,
    DecryptionError,
    ValidationError,
)
from openssl_encrypt.modules.hsm_cr_pepper import (
    HSMDeviceSelectionError,
    device_tag_matches,
    is_valid_device_tag,
    new_device_tag,
    normalise_cr_pepper,
    requested_derivation,
    select_bound_device,
)

WRITES_DEVICE_TAG = False

SERIAL = 12345678
OTHER = 87654321
RESPONSE = bytes(range(20))
PASSWORD = b"Device-Binding-355!"
HASH_CONFIG = {
    "sha512": 0,
    "sha256": 0,
    "pbkdf2_iterations": 0,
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


class TestDeviceTag(unittest.TestCase):
    def test_a_tag_matches_its_serial_and_no_other(self):
        tag = new_device_tag(SERIAL)
        self.assertTrue(is_valid_device_tag(tag))
        self.assertEqual(set(tag), {"scheme", "salt", "digest"})
        self.assertTrue(device_tag_matches(tag, SERIAL))
        self.assertFalse(device_tag_matches(tag, OTHER))
        self.assertFalse(device_tag_matches(tag, None))

    def test_the_serial_is_not_recoverable_from_the_text_of_the_tag(self):
        text = json.dumps(new_device_tag(SERIAL))
        self.assertNotIn(str(SERIAL), text)
        self.assertNotIn(base64.b64encode(str(SERIAL).encode()).decode().rstrip("="), text)

    def test_two_tags_for_one_serial_differ(self):
        self.assertNotEqual(new_device_tag(SERIAL), new_device_tag(SERIAL))

    def test_the_digest_is_argon2id_with_the_documented_parameters(self):
        from argon2.low_level import Type, hash_secret_raw

        tag = new_device_tag(SERIAL)
        expected = hash_secret_raw(
            secret=b"openssl_encrypt/hsm/device-tag/v1\x00" + b"12345678",
            salt=base64.b64decode(tag["salt"]),
            time_cost=3,
            memory_cost=65536,
            parallelism=1,
            hash_len=16,
            type=Type.ID,
        )
        self.assertEqual(base64.b64decode(tag["digest"]), expected)
        self.assertEqual(tag["scheme"], "argon2id-v1")

    def test_the_published_vector(self):
        """FORMAT.md 5.6: serial 12345678, salt 00..0f."""
        digest = hsm_cr_pepper._device_tag_digest(SERIAL, bytes(range(16)))
        self.assertEqual(digest.hex(), "3d332c39a15ee21f40432b6d8f2503ea")

    def test_malformed_tags_are_rejected(self):
        good = new_device_tag(SERIAL)
        bad = [
            None,
            "x",
            [],
            {},
            {**good, "extra": 1},
            {k: v for k, v in good.items() if k != "salt"},
            {**good, "scheme": "sha256"},
            {**good, "salt": "!!!"},
            {**good, "salt": base64.b64encode(b"short").decode()},
            {**good, "digest": base64.b64encode(b"x" * 32).decode()},
            {**good, "digest": 5},
            {**good, "salt": "A" * 5000},
        ]
        for value in bad:
            with self.subTest(value=repr(value)[:40]):
                self.assertFalse(is_valid_device_tag(value))
                self.assertFalse(device_tag_matches(value, SERIAL))

    def test_invalid_serials_get_no_tag(self):
        for value in (-1, True, "1", None, 2**63):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    new_device_tag(value)


class _CleanChoice(unittest.TestCase):
    """No device is named by an earlier test or by the developer's shell."""

    def setUp(self):
        super().setUp()
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop(hsm_cr_pepper.EXPLICIT_SERIAL_ENV, None)
        hsm_cr_pepper.set_explicit_device_serial(None)
        self.addCleanup(hsm_cr_pepper.set_explicit_device_serial, None)


class TestSelection(_CleanChoice):
    def setUp(self):
        super().setUp()
        self.a, self.b = object(), object()
        self.entries = [(self.a, SERIAL), (self.b, OTHER)]

    def test_a_tag_picks_its_device_among_several(self):
        device, serial = select_bound_device(
            self.entries, None, "YubiKey", wanted_tag=new_device_tag(OTHER)
        )
        self.assertIs(device, self.b)
        self.assertEqual(serial, OTHER)

    def test_several_devices_and_a_tag_for_none_of_them_is_refused(self):
        with self.assertRaises(HSMDeviceSelectionError) as caught:
            select_bound_device(self.entries, None, "YubiKey", wanted_tag=new_device_tag(1))
        self.assertIn("--hsm-serial", str(caught.exception))
        self.assertNotIn(str(SERIAL), str(caught.exception))
        self.assertNotIn(str(OTHER), str(caught.exception))

    def test_a_single_device_stands_in_for_the_recorded_one(self):
        device, _ = select_bound_device(
            [(self.a, SERIAL)], None, "YubiKey", wanted_tag=new_device_tag(OTHER)
        )
        self.assertIs(device, self.a)

    def test_the_named_device_wins_over_the_recorded_one(self):
        device, serial = select_bound_device(
            self.entries, SERIAL, "YubiKey", wanted_tag=None, explicit_serial=OTHER
        )
        self.assertIs(device, self.b)
        self.assertEqual(serial, OTHER)

    def test_a_named_device_that_is_absent_is_refused_even_with_one_device(self):
        with self.assertRaises(HSMDeviceSelectionError) as caught:
            select_bound_device([(self.a, SERIAL)], None, "YubiKey", explicit_serial=OTHER)
        self.assertNotIn(str(OTHER), str(caught.exception))
        self.assertNotIn(str(SERIAL), str(caught.exception))

    def test_devices_without_a_serial_cannot_be_named(self):
        with self.assertRaises(HSMDeviceSelectionError):
            select_bound_device([(self.a, None)], None, "OnlyKey", explicit_serial=SERIAL)

    def test_several_devices_without_a_serial_get_no_serial_hint(self):
        with self.assertRaises(HSMDeviceSelectionError) as caught:
            select_bound_device([(self.a, None), (self.b, None)], None, "OnlyKey")
        self.assertNotIn("--hsm-serial", str(caught.exception))

    def test_no_serial_is_logged(self):
        with self.assertLogs(hsm_cr_pepper.logger, level=logging.DEBUG) as logs:
            select_bound_device([(self.a, SERIAL)], OTHER, "YubiKey")
            select_bound_device([(self.a, SERIAL)], None, "YubiKey", wanted_tag=new_device_tag(1))
        text = "\n".join(logs.output)
        self.assertNotIn(str(SERIAL), text)
        self.assertNotIn(str(OTHER), text)

    def test_the_refusal_is_still_a_runtime_error(self):
        self.assertTrue(issubclass(HSMDeviceSelectionError, RuntimeError))


class TestExplicitSerial(_CleanChoice):

    def test_unset_means_no_choice(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(hsm_cr_pepper.EXPLICIT_SERIAL_ENV, None)
            self.assertIsNone(hsm_cr_pepper.explicit_device_serial())

    def test_the_environment_names_a_device(self):
        with mock.patch.dict(os.environ, {hsm_cr_pepper.EXPLICIT_SERIAL_ENV: str(SERIAL)}):
            self.assertEqual(hsm_cr_pepper.explicit_device_serial(), SERIAL)

    def test_the_option_wins_over_the_environment(self):
        hsm_cr_pepper.set_explicit_device_serial(OTHER)
        with mock.patch.dict(os.environ, {hsm_cr_pepper.EXPLICIT_SERIAL_ENV: str(SERIAL)}):
            self.assertEqual(hsm_cr_pepper.explicit_device_serial(), OTHER)

    def test_a_malformed_environment_value_fails_closed_without_echo(self):
        for value in ("abc", "-5", "1 2", "0x10", "9" * 30, "١٢٣"):
            with self.subTest(value=value):
                with mock.patch.dict(os.environ, {hsm_cr_pepper.EXPLICIT_SERIAL_ENV: value}):
                    with self.assertRaises(HSMDeviceSelectionError) as caught:
                        hsm_cr_pepper.explicit_device_serial()
                self.assertNotIn(value, str(caught.exception))

    def test_the_command_line_type_does_not_echo(self):
        from openssl_encrypt.modules.crypt_cli_subparser import _hsm_serial_arg

        self.assertEqual(_hsm_serial_arg("42"), 42)
        with self.assertRaises(argparse.ArgumentTypeError) as caught:
            _hsm_serial_arg("secret-looking-text")
        self.assertNotIn("secret-looking-text", str(caught.exception))

    def test_every_hsm_command_accepts_the_option(self):
        from openssl_encrypt.modules.crypt_cli import _apply_hsm_device_choice
        from openssl_encrypt.modules.crypt_cli_subparser import build_subparser

        parser = build_subparser()
        args = parser.parse_args(
            ["encrypt", "-i", "in", "-o", "out", "--hsm", "yubikey", "--hsm-serial", "42"]
        )
        self.assertEqual(args.hsm_serial, 42)
        _apply_hsm_device_choice(args)
        self.assertEqual(hsm_cr_pepper.explicit_device_serial(), 42)
        # a later run in the same process without the option names no device
        _apply_hsm_device_choice(SimpleNamespace())
        self.assertIsNone(hsm_cr_pepper.explicit_device_serial())

    def test_the_other_hsm_commands_and_the_legacy_parser_accept_it(self):
        from openssl_encrypt.modules.crypt_cli_subparser import build_subparser

        parser = build_subparser()
        for argv in (
            ["decrypt", "-i", "in", "-o", "out", "--hsm", "yubikey", "--hsm-serial", "7"],
            ["derive-password", "--hsm", "yubikey", "--hsm-serial", "7"],
            ["identity", "create", "--name", "n", "--hsm-serial", "7"],
        ):
            with self.subTest(command=argv[0]):
                with contextlib.redirect_stderr(io.StringIO()):
                    try:
                        args = parser.parse_args(argv)
                    except SystemExit:
                        # a command with further required arguments: the option
                        # itself must at least be known to its parser
                        args, _unknown = parser.parse_known_args(argv)
                self.assertEqual(args.hsm_serial, 7)
        with open(crypt_core.__file__.replace("crypt_core.py", "crypt_cli.py")) as handle:
            source = handle.read()
        self.assertIn('"--hsm-serial",\n        type=_hsm_serial_arg', source)

    def test_the_option_without_a_token_that_has_serials_is_refused(self):
        from openssl_encrypt.modules.crypt_cli import _apply_hsm_device_choice

        for hsm in ("piv", "fido2", None):
            with self.subTest(hsm=hsm):
                err = io.StringIO()
                with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as caught:
                    _apply_hsm_device_choice(SimpleNamespace(hsm=hsm, hsm_serial=SERIAL))
                self.assertEqual(caught.exception.code, 2)
                self.assertNotIn(str(SERIAL), err.getvalue())
                self.assertIsNone(hsm_cr_pepper.explicit_device_serial())

    def test_the_debug_argument_dump_redacts_the_serial(self):
        from openssl_encrypt.modules.crypt_cli import SECRET_VALUE_CLI_OPTIONS

        self.assertIn("--hsm-serial", SECRET_VALUE_CLI_OPTIONS)


class TestRealPlugins(_CleanChoice):
    """The plugins themselves, with the device enumeration replaced."""

    def _yubikey(self, serials, **config):
        from openssl_encrypt.unittests.test_hsm_cr_pepper_324 import (
            SALT,
            YubikeyHSMPlugin,
            _ctx,
            _yk_entry,
        )

        plugin = YubikeyHSMPlugin()
        session = mock.MagicMock()
        session.calculate_hmac_sha1.return_value = bytes.fromhex(
            "b617318655057264e28bc0b6fb378c8ef146be00"
        )
        entries = [_yk_entry(serial) for serial in serials]
        with mock.patch("ykman.device.list_all_devices", return_value=entries), mock.patch(
            "yubikit.core.otp.OtpConnection"
        ), mock.patch("yubikit.yubiotp.YubiOtpSession", return_value=session):
            return plugin.get_hsm_pepper(SALT, _ctx(plugin, slot=1, **config)), entries

    def test_a_recorded_tag_picks_the_device_among_several(self):
        result, _ = self._yubikey([111, 222, 333], device_tag=new_device_tag(222))
        self.assertTrue(result.success, result.message)
        self.assertEqual(result.data["device_serial"], 222)

    def test_a_tag_for_an_absent_device_is_refused_with_several_connected(self):
        result, entries = self._yubikey([111, 222], device_tag=new_device_tag(999))
        self.assertFalse(result.success)
        for entry in entries:
            entry[0].open_connection.assert_not_called()

    def test_a_malformed_tag_never_reaches_a_device(self):
        result, entries = self._yubikey([111], device_tag={"scheme": "argon2id-v1"})
        self.assertFalse(result.success)
        entries[0][0].open_connection.assert_not_called()

    def test_the_named_device_is_used(self):
        hsm_cr_pepper.set_explicit_device_serial(333)
        result, _ = self._yubikey([111, 222, 333], device_serial=111)
        self.assertTrue(result.success, result.message)
        self.assertEqual(result.data["device_serial"], 333)

    def test_the_environment_names_the_device(self):
        os.environ[hsm_cr_pepper.EXPLICIT_SERIAL_ENV] = "222"
        result, _ = self._yubikey([111, 222])
        self.assertTrue(result.success, result.message)
        self.assertEqual(result.data["device_serial"], 222)

    def test_a_malformed_environment_value_is_an_error_result(self):
        os.environ[hsm_cr_pepper.EXPLICIT_SERIAL_ENV] = "not-a-serial"
        result, entries = self._yubikey([111])
        self.assertFalse(result.success)
        self.assertNotIn("not-a-serial", result.message)
        entries[0][0].open_connection.assert_not_called()

    def test_yubikey_slot_detection_reports_several_devices(self):
        from openssl_encrypt.unittests.test_hsm_cr_pepper_324 import YubikeyHSMPlugin, _yk_entry

        plugin = YubikeyHSMPlugin()
        entries = [_yk_entry(111), _yk_entry(222)]
        with mock.patch("ykman.device.list_all_devices", return_value=entries), mock.patch(
            "yubikit.core.otp.OtpConnection"
        ), mock.patch("yubikit.yubiotp.YubiOtpSession"):
            with self.assertRaises(HSMDeviceSelectionError):
                plugin._find_challenge_response_slot()


class _Plugin:
    """Stands in for the YubiKey plugin: honours the derivation, records contexts."""

    plugin_id = "yubikey_hsm"
    name = "fake yubikey"

    def __init__(self, serial=SERIAL):
        self.serial = serial
        self.contexts = []

    def initialize(self, config):
        return SimpleNamespace(success=True, message="")

    def get_hsm_pepper(self, salt, context):
        self.contexts.append(dict(context.config))
        derivation = requested_derivation(context.config)
        return SimpleNamespace(
            success=True,
            message="",
            data={
                "hsm_pepper": normalise_cr_pepper(RESPONSE, salt, derivation),
                "slot": 1,
                "pepper_derivation": derivation,
                "device_serial": self.serial,
            },
        )


class TestFiles(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="hsm355-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.plain = os.path.join(self.tmp, "p.txt")
        self.enc = os.path.join(self.tmp, "p.enc")
        self.dec = os.path.join(self.tmp, "p.dec")
        with open(self.plain, "wb") as handle:
            handle.write(b"device binding 355\n" * 16)

    def _encrypt(self, plugin):
        with contextlib.redirect_stderr(io.StringIO()):
            encrypt_file(
                input_file=self.plain,
                output_file=self.enc,
                password=PASSWORD,
                hash_config=json.loads(json.dumps(HASH_CONFIG)),
                quiet=True,
                algorithm=EncryptionAlgorithm.AES_GCM,
                hsm_plugin=plugin,
            )

    def _decrypt(self, plugin):
        with contextlib.redirect_stderr(io.StringIO()):
            decrypt_file(
                input_file=self.enc,
                output_file=self.dec,
                password=PASSWORD,
                quiet=True,
                hsm_plugin=plugin,
            )
        with open(self.dec, "rb") as handle:
            return handle.read()

    def _metadata(self):
        with open(self.enc, "rb") as handle:
            return json.loads(base64.b64decode(handle.read().split(b":", 1)[0]))

    def test_what_a_new_file_records(self):
        self._encrypt(_Plugin())
        config = self._metadata()["encryption"]["hsm_config"]
        if WRITES_DEVICE_TAG:
            self.assertNotIn("device_serial", config)
            self.assertTrue(device_tag_matches(config["device_tag"], SERIAL))
            with open(self.enc, "rb") as handle:
                header = base64.b64decode(handle.read().split(b":", 1)[0])
            self.assertNotIn(str(SERIAL).encode(), header)
        else:
            self.assertEqual(config["device_serial"], SERIAL)
            self.assertNotIn("device_tag", config)

    def test_a_new_file_decrypts_and_hands_its_binding_to_the_plugin(self):
        self._encrypt(_Plugin())
        plugin = _Plugin()
        self.assertEqual(self._decrypt(plugin), b"device binding 355\n" * 16)
        handed = plugin.contexts[0]
        if WRITES_DEVICE_TAG:
            self.assertTrue(device_tag_matches(handed["device_tag"], SERIAL))
            self.assertNotIn("device_serial", handed)
        else:
            self.assertEqual(handed["device_serial"], SERIAL)

    def test_the_binding_is_authenticated(self):
        self._encrypt(_Plugin())
        with open(self.enc, "rb") as handle:
            head, rest = handle.read().split(b":", 1)
        metadata = json.loads(base64.b64decode(head))
        config = metadata["encryption"]["hsm_config"]
        config.pop("device_serial", None)
        config["device_tag"] = new_device_tag(OTHER)
        with open(self.enc, "wb") as handle:
            handle.write(base64.b64encode(json.dumps(metadata).encode()) + b":" + rest)
        with self.assertRaises((AuthenticationError, DecryptionError, ValidationError)) as caught:
            self._decrypt(_Plugin())
        self.assertIn("authentication", str(caught.exception).lower())

    def test_file_info_never_shows_a_serial_that_is_not_stored(self):
        self._encrypt(_Plugin())
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            crypt_core.print_file_info(self.enc)
        if WRITES_DEVICE_TAG:
            self.assertNotIn(str(SERIAL), err.getvalue())
            self.assertIn("serial not stored", err.getvalue())
        else:
            self.assertIn(str(SERIAL), err.getvalue())


class TestStoredBinding(unittest.TestCase):
    """The reader side is the same on both lines."""

    def _context(self):
        return SimpleNamespace(config={})

    def test_a_tag_is_handed_to_the_plugin(self):
        tag = new_device_tag(SERIAL)
        context = self._context()
        crypt_core._apply_hsm_binding(context, {"slot": 1, "device_tag": tag}, "yubikey_hsm")
        self.assertEqual(context.config["device_tag"], tag)
        self.assertNotIn("device_serial", context.config)

    def test_a_cleartext_serial_is_still_read(self):
        context = self._context()
        crypt_core._apply_hsm_binding(context, {"device_serial": SERIAL}, "yubikey_hsm")
        self.assertEqual(context.config["device_serial"], SERIAL)

    def test_a_malformed_tag_is_refused(self):
        for value in ("x", {}, {"scheme": "argon2id-v1"}, 5, [1]):
            with self.subTest(value=repr(value)):
                with self.assertRaises(crypt_core.KeyDerivationError):
                    crypt_core._apply_hsm_binding(
                        self._context(), {"device_tag": value}, "yubikey_hsm"
                    )

    def test_a_tag_of_a_later_scheme_names_no_device(self):
        context = self._context()
        later = {"scheme": "argon2id-v2", "salt": "AAAA", "digest": "BBBB", "cost": "x"}
        crypt_core._apply_hsm_binding(context, {"device_tag": later}, "yubikey_hsm")
        self.assertNotIn("device_tag", context.config)
        self.assertNotIn("device_serial", context.config)

    def test_something_that_is_not_a_tag_is_refused_whatever_its_scheme(self):
        bad = [
            {"scheme": "Argon2id V2"},
            {"scheme": "v2", "salt": 5},
            {"scheme": "v2", "salt": "A" * 300},
            {"scheme": "v2", **{f"k{i}": "x" for i in range(9)}},
            {"salt": "AAAA"},
        ]
        for value in bad:
            with self.subTest(value=repr(value)[:40]):
                with self.assertRaises(crypt_core.KeyDerivationError):
                    crypt_core._apply_hsm_binding(
                        self._context(), {"device_tag": value}, "yubikey_hsm"
                    )

    def test_serial_and_tag_together_are_refused(self):
        with self.assertRaises(crypt_core.KeyDerivationError):
            crypt_core._apply_hsm_binding(
                self._context(),
                {"device_serial": SERIAL, "device_tag": new_device_tag(SERIAL)},
                "yubikey_hsm",
            )

    def test_the_builder_writes_either_form(self):
        tag = new_device_tag(SERIAL)
        self.assertEqual(crypt_core._build_hsm_config(1, None, tag), {"slot": 1, "device_tag": tag})
        self.assertEqual(
            crypt_core._build_hsm_config(1, None, SERIAL), {"slot": 1, "device_serial": SERIAL}
        )
        with self.assertRaises(ValueError):
            crypt_core._build_hsm_config(1, None, {"scheme": "argon2id-v1"})


class TestIdentitySlotDetection(unittest.TestCase):
    def test_several_devices_are_reported_as_such(self):
        from openssl_encrypt.modules import identity_protection as ip

        service = ip.IdentityKeyProtectionService.__new__(ip.IdentityKeyProtectionService)
        plugin = mock.Mock()
        plugin._find_challenge_response_slot.side_effect = HSMDeviceSelectionError(
            "2 YubiKey devices are connected."
        )
        with mock.patch.object(service, "_get_hsm_plugin", return_value=plugin):
            with self.assertRaises(ip.HSMNotAvailableError) as caught:
                service.detect_hsm_slot()
        self.assertIn("devices are connected", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
