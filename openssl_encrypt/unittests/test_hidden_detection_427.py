#!/usr/bin/env python3
"""gitlab#427: format detection and what the command line says about the format.

The detection of a decrypt run peeled a hidden header whenever the file
looked hidden, ignoring ``--legacy-format`` / ``--hidden-header``. A plain
recipient-mode file whose header is longer than the classification reads
looks hidden; a keyless peel that "succeeds" on it replaced the header by
something that is none, and the file took the password route.
"""

import base64
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from openssl_encrypt.modules import crypt_cli, crypt_core


def _plain_recipient_file(folder, recipients=900):
    """A plain recipient-style container whose header is larger than 4 MiB."""
    metadata = {
        "format_version": 7,
        "mode": "asymmetric",
        "asymmetric": {
            "recipients": [
                {"key_id": "%064x" % number, "wrapped": "A" * 4000} for number in range(recipients)
            ]
        },
    }
    header = base64.b64encode(json.dumps(metadata).encode("utf-8"))
    path = os.path.join(folder, "many-recipients.enc")
    with open(path, "wb") as handle:
        handle.write(header + b":" + base64.b64encode(os.urandom(2048)))
    return path, header


class TestDetectionFollowsTheCommandLine(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.path, self.header = _plain_recipient_file(self.tmp)
        self.assertGreater(len(self.header), crypt_core._HIDDEN_DETECT_CAP)
        self.content = self.header + b":"

    def _peel_that_succeeds_on_garbage(self):
        return mock.patch.object(
            crypt_core, "_maybe_peel_hidden", return_value=(base64.b64encode(b"\x00garbage"), 99)
        )

    def test_the_large_plain_header_looks_hidden_to_the_classification(self):
        """Why the peel is attempted at all: no colon within what is read."""
        from openssl_encrypt.modules.hidden_header import is_hidden_format

        self.assertTrue(is_hidden_format(self.content[:65536]))

    def test_a_peel_that_is_no_header_is_not_used(self):
        with self._peel_that_succeeds_on_garbage():
            out = crypt_cli._peeled_detection_prefix(self.path, self.content, None)
        self.assertEqual(out, self.content)

    def test_legacy_format_is_never_peeled(self):
        with self._peel_that_succeeds_on_garbage() as peel:
            out = crypt_cli._peeled_detection_prefix(self.path, self.content, None, False)
        self.assertEqual(out, self.content)
        peel.assert_not_called()

    def test_hidden_header_takes_the_peel_as_it_is(self):
        header = base64.b64encode(json.dumps({"format_version": 7}).encode())
        with mock.patch.object(crypt_core, "_maybe_peel_hidden", return_value=(header, 99)) as peel:
            out = crypt_cli._peeled_detection_prefix(self.path, self.content, None, True)
        self.assertEqual(out, header + b":")
        self.assertIs(peel.call_args.args[3], True)

    def test_a_peel_that_is_a_header_is_used_when_finding_out(self):
        header = base64.b64encode(json.dumps({"format_version": 14, "mode": "x"}).encode())
        with mock.patch.object(crypt_core, "_maybe_peel_hidden", return_value=(header, 99)):
            out = crypt_cli._peeled_detection_prefix(self.path, self.content, None)
        self.assertEqual(out, header + b":")

    def test_what_counts_as_a_header(self):
        good = base64.b64encode(json.dumps({"format_version": 7}).encode())
        self.assertTrue(crypt_cli._peel_is_a_header(good))
        for bad in (
            b"not base64 at all!",
            base64.b64encode(b"\x00\xff\x10 no json"),
            base64.b64encode(b"[1, 2, 3]"),
            base64.b64encode(json.dumps({"mode": "asymmetric"}).encode()),
            b"",
        ):
            self.assertFalse(crypt_cli._peel_is_a_header(bad), bad[:20])

    def test_detection_hands_the_options_on(self):
        with mock.patch.object(
            crypt_cli, "_peeled_detection_prefix", side_effect=lambda f, c, p, h=None: c
        ) as peel:
            crypt_cli.detect_encryption_type(self.path, False)
            self.assertIs(peel.call_args.args[3], False)
            crypt_cli.detect_encryption_type(self.path)
            self.assertIsNone(peel.call_args.args[3])

    def test_the_real_peel_leaves_the_large_plain_header_alone(self):
        with open(self.path, "rb") as handle:
            content = handle.read()
        for hidden in (None, False):
            self.assertEqual(
                crypt_cli._peeled_detection_prefix(self.path, content, None, hidden), content
            )


class TestPeelCache(unittest.TestCase):
    """One run peels the header of its input once; nothing outlives the run."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.addCleanup(crypt_core.clear_hidden_peel_cache)
        self.path = os.path.join(self.tmp, "hidden.bin")
        with open(self.path, "wb") as handle:
            handle.write(os.urandom(4096))
        self.reads = []

        def read(handle, second_password=None):
            self.reads.append(second_password)
            return b'{"format_version": 14}', 512

        patch = mock.patch(
            "openssl_encrypt.modules.hidden_header.read_hidden_header", side_effect=read
        )
        patch.start()
        self.addCleanup(patch.stop)

    def _peel(self, password=b"second", hidden=True):
        return crypt_core._maybe_peel_hidden(self.path, False, password, hidden)

    def test_a_library_caller_peels_every_time(self):
        self.assertIsNone(crypt_core._peel_cache)
        self._peel()
        self._peel()
        self.assertEqual(len(self.reads), 2)

    def test_a_run_peels_once(self):
        crypt_core.start_hidden_peel_cache()
        first = self._peel()
        self.assertEqual(self._peel(), first)
        self.assertEqual(self._peel("second"), first)  # the same password as text
        self.assertEqual(len(self.reads), 1)

    def test_another_password_or_a_changed_file_is_peeled_again(self):
        crypt_core.start_hidden_peel_cache()
        self._peel()
        self._peel(b"another")
        self._peel(None)
        self.assertEqual(len(self.reads), 3)
        with open(self.path, "ab") as handle:
            handle.write(b"more")
        self._peel()
        self.assertEqual(len(self.reads), 4)

    def test_a_failed_peel_is_not_remembered(self):
        crypt_core.start_hidden_peel_cache()
        with mock.patch(
            "openssl_encrypt.modules.hidden_header.read_hidden_header",
            side_effect=ValueError("wrong second password"),
        ):
            with self.assertRaises(ValueError):
                self._peel()
        self._peel()
        self.assertEqual(len(self.reads), 1)

    def test_the_password_is_not_in_the_cache_and_the_end_of_a_run_empties_it(self):
        crypt_core.start_hidden_peel_cache()
        self._peel(b"Second-Password-For-Header-1!")
        self.assertNotIn(b"Second-Password-For-Header-1!", repr(crypt_core._peel_cache).encode())
        self.assertEqual(len(crypt_core._peel_cache["entries"]), 1)
        entries = crypt_core._peel_cache["entries"]
        crypt_core.clear_hidden_peel_cache()
        self.assertIsNone(crypt_core._peel_cache)
        self.assertEqual(entries, {})

    def test_a_run_of_the_command_line_starts_and_ends_the_cache(self):
        import contextlib
        import io
        import sys

        seen = []
        real = crypt_core.start_hidden_peel_cache

        def started():
            real()
            seen.append(crypt_core._peel_cache is not None)

        with mock.patch.object(crypt_core, "start_hidden_peel_cache", started), mock.patch.object(
            sys,
            "argv",
            ["openssl-encrypt", "decrypt", "-i", self.path, "-o", self.path + ".out", "-q"],
        ), mock.patch.dict(
            os.environ, {"CRYPT_PASSWORD": "Correct-Horse-Battery-Staple-9!x"}
        ), contextlib.redirect_stderr(
            io.StringIO()
        ), contextlib.redirect_stdout(
            io.StringIO()
        ):
            try:
                crypt_cli.main()
            except SystemExit:
                pass
        self.assertEqual(seen, [True])
        self.assertIsNone(crypt_core._peel_cache)


def _liboqs() -> bool:
    try:
        from openssl_encrypt.modules.pqc_signing import LIBOQS_AVAILABLE

        return bool(LIBOQS_AVAILABLE)
    except Exception:
        return False


@unittest.skipUnless(_liboqs(), "liboqs")
class TestKeyedHiddenRecipientFile(unittest.TestCase):
    """A recipient-mode file with a keyed hidden header, decrypted without
    ``--with-key``: the detection peeled keyless only, found no identity and
    the run ended with "This should not happen after auto-detection"."""

    PASSPHRASE = "identity-pass-427"
    SECOND = "Second-Password-For-Header-1!"

    def setUp(self):
        from pathlib import Path

        from openssl_encrypt.modules.identity import Identity, IdentityStore

        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        store = os.path.join(self.tmp, "store")
        identities = IdentityStore(base_path=Path(store))
        for name in ("alice427", "bob427"):
            identities.add_identity(Identity.generate(name, None, self.PASSPHRASE), self.PASSPHRASE)
        patch = mock.patch.dict(os.environ, {"OPENSSL_ENCRYPT_IDENTITY_STORE": store})
        patch.start()
        self.addCleanup(patch.stop)
        self.plain = os.path.join(self.tmp, "plain.txt")
        with open(self.plain, "w", encoding="utf-8") as handle:
            handle.write("gitlab#427\n")
        self.enc = os.path.join(self.tmp, "msg.enc")
        code, err = self._run(
            "encrypt",
            "-i",
            self.plain,
            "-o",
            self.enc,
            "--for-identity",
            "alice427",
            "--sign-with",
            "bob427",
            "--hidden-header",
            "--second-password",
            self.SECOND,
            "--quiet",
        )
        self.assertEqual(code, 0, err[-800:])

    def _run(self, *argv):
        import contextlib
        import getpass
        import io
        import sys

        err = io.StringIO()
        code = 0
        with mock.patch.object(sys, "argv", ["openssl-encrypt", *argv]), mock.patch.object(
            getpass, "getpass", return_value=self.PASSPHRASE
        ), contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            try:
                code = crypt_cli.main() or 0
            except SystemExit as leaving:
                code = leaving.code if isinstance(leaving.code, int) else (1 if leaving.code else 0)
        return code, err.getvalue()

    def test_the_identity_is_found_and_the_header_is_peeled_once(self):
        from openssl_encrypt.modules import hidden_header

        keyed = []
        real = hidden_header.read_hidden_header

        def counting(handle, second_password=None, *args, **kwargs):
            if second_password:
                keyed.append(1)
            return real(handle, second_password=second_password, *args, **kwargs)

        out = os.path.join(self.tmp, "back.txt")
        with mock.patch.object(hidden_header, "read_hidden_header", counting):
            code, err = self._run(
                "decrypt",
                "-i",
                self.enc,
                "-o",
                out,
                "--second-password",
                self.SECOND,
                "--no-verify",
            )
        self.assertEqual(code, 0, err[-800:])
        self.assertNotIn("This should not happen", err)
        self.assertIn("alice427", err)  # "Using identity ..."
        with open(out, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "gitlab#427\n")
        self.assertEqual(len(keyed), 1, "the keyed profile ran more than once")
        self.assertIsNone(crypt_core._peel_cache)

    def test_the_message_for_a_file_without_an_identity_names_the_option(self):
        text = crypt_cli._NO_IDENTITY_FOR_RECIPIENT_FILE
        self.assertIn("--with-key", text)
        self.assertNotIn("should not happen", text)
        import inspect

        self.assertNotIn(
            "This should not happen after auto-detection", inspect.getsource(crypt_cli)
        )


if __name__ == "__main__":
    unittest.main()
