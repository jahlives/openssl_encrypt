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


if __name__ == "__main__":
    unittest.main()
