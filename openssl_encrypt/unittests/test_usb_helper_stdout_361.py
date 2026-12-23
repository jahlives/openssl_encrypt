#!/usr/bin/env python3
"""
Regression test for gitlab#361 — the generated USB wrapper (``crypt.py``) must
write decrypted content to stdout, never to stderr.

The template decrypted to a temp file and, when the content was valid UTF-8,
emitted it with its local ``eprint(...)`` (stderr), while binary content went
to ``sys.stdout.buffer``. Plaintext in the diagnostic stream is captured by
logs and lost from pipelines.
"""

import py_compile
import re
import shutil
import tempfile
import unittest
from pathlib import Path

from openssl_encrypt.modules.portable_media.usb_creator import USBDriveCreator


class TestGeneratedHelperWritesPlaintextToStdout(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.portable_root = self.tmp / "portable"
        self.portable_root.mkdir()
        USBDriveCreator()._create_transparent_encryption_helpers(self.portable_root)
        self.source = (self.portable_root / "crypt.py").read_text(encoding="utf-8")

    def test_text_content_goes_to_stdout(self):
        self.assertNotIn("eprint(text_content", self.source)
        self.assertIn("copyfileobj(f, sys.stdout.buffer)", self.source)
        # staging file in a private directory on the drive, never pre-created
        self.assertIn('tempfile.mkdtemp(prefix=".decrypt-", dir=str(workspace_dir))', self.source)
        self.assertNotIn("NamedTemporaryFile(mode='w+b', delete=False)", self.source)
        # one binary-safe write for both branches: no text re-encoding path left
        self.assertNotIn("text_content = content.decode", self.source)

    def test_output_flag_forms_are_recognised_on_both_branches(self):
        self.assertEqual(self.source.count('in ("-o", "--output")'), 2)
        self.assertIn("args = _normalise_output_args(args)", self.source)
        self.assertIn('a.startswith("--output=") or a.startswith("-o=")', self.source)
        self.assertIn("a[2:]", self.source)  # -oPATH
        # the normaliser itself, executed from the generated source
        ns = {}
        start = self.source.index("def _normalise_output_args")
        end = self.source.index("def run_unlock")
        exec(self.source[start:end], ns)
        norm = ns["_normalise_output_args"]
        self.assertEqual(norm(["-i", "x", "--output=y"]), ["-i", "x", "-o", "y"])
        self.assertEqual(norm(["-i", "x", "-oy"]), ["-i", "x", "-o", "y"])
        self.assertEqual(norm(["-i", "x", "--", "-o=keep"]), ["-i", "x", "--", "-o=keep"])

    def test_staging_plaintext_is_shredded_not_unlinked(self):
        # the bundled lib is on sys.path from module level, so the import resolves on
        # a host without openssl_encrypt installed
        head = self.source[: self.source.index("def eprint")]  # before the FIRST function
        self.assertIn('_LIB_DIR = Path(__file__).parent / "openssl_encrypt_lib"', head)
        self.assertIn("sys.path.insert(0, str(_LIB_DIR))", head)
        self.assertIn("secure_shred_file(", self.source)
        self.assertIn("could not shred the staging plaintext file", self.source)

    def test_status_line_stays_on_stderr(self):
        self.assertIn('eprint("\\n✓ File decrypted successfully")', self.source)

    def test_generated_script_compiles(self):
        py_compile.compile(str(self.portable_root / "crypt.py"), doraise=True)


if __name__ == "__main__":
    unittest.main()
