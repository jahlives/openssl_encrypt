#!/usr/bin/env python3
"""gitlab#419: integrity plugin timeouts; a requested verification without a verdict."""

import inspect
import io
import unittest
from unittest import mock

from openssl_encrypt.modules import crypt_core, json_output
from openssl_encrypt.plugins.integrity import integrity_plugin
from openssl_encrypt.plugins.integrity.config import IntegrityConfig


class TestEveryRequestHasATimeout(unittest.TestCase):
    def test_timeout_is_passed_with_the_request(self):
        config = IntegrityConfig.__new__(IntegrityConfig)
        config.server_url = "https://integrity.example.com"
        config.connect_timeout_seconds = 7
        config.read_timeout_seconds = 11
        plugin = integrity_plugin.IntegrityPlugin.__new__(integrity_plugin.IntegrityPlugin)
        plugin.config = config
        session = mock.Mock()
        session.request.return_value.json.return_value = {"ok": True}
        with mock.patch.object(plugin, "_get_session", return_value=session, create=True):
            self.assertEqual(plugin._make_request("GET", "/hashes"), {"ok": True})
        self.assertEqual(session.request.call_args.kwargs["timeout"], (7, 11))

    def test_no_ineffective_session_attribute(self):
        self.assertNotIn("_session.timeout", inspect.getsource(integrity_plugin))


class TestNoVerdict(unittest.TestCase):
    def setUp(self):
        json_output.reset_emitted()
        self.addCleanup(json_output.reset_emitted)

    def _call(self, quiet, tty=False, answer=None):
        """``tty``: whether the process has a terminal; ``answer``: what is typed there."""
        from openssl_encrypt.modules import key_resolver

        err = io.StringIO()
        asked = []

        def ask(prompt, shown_first=""):
            asked.append(prompt)
            return answer if tty else None

        stdin = mock.Mock()
        stdin.isatty.return_value = True
        stdin.readline.return_value = "yes\n"  # a pipe that says yes must not count
        patches = [
            mock.patch.object(
                crypt_core, "eprint", lambda *a, **k: err.write(" ".join(map(str, a)) + "\n")
            ),
            mock.patch.object(key_resolver, "_ask_on_the_terminal", ask),
            mock.patch.object(crypt_core.sys, "stdin", stdin),
            mock.patch.object(
                crypt_core,
                "prompt_and_read",
                side_effect=AssertionError("standard input must not be asked"),
            ),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        raised = None
        try:
            crypt_core._integrity_check_gave_no_verdict("ConnectionError: refused\x1b[31m", quiet)
        except crypt_core.IntegrityVerificationError as exc:
            raised = exc
        self.asked = asked
        return raised, err.getvalue()

    def test_said_under_quiet_and_escapes_sanitized(self):
        raised, err = self._call(quiet=True)
        self.assertIn("--verify-integrity", err)
        self.assertNotIn("\x1b", err)
        if crypt_core.INTEGRITY_NO_VERDICT_REFUSED:
            self.assertIsNotNone(raised)
        else:
            self.assertIsNone(raised)
            self.assertIn("WARNING", err)
            self.assertTrue(any("--verify-integrity" in w for w in json_output._warnings))

    def test_refusing_line_asks_at_a_terminal(self):
        if not crypt_core.INTEGRITY_NO_VERDICT_REFUSED:
            self.skipTest("this line warns and goes on")
        raised, _ = self._call(quiet=False, tty=True, answer="n")
        self.assertIsNotNone(raised)
        raised, _ = self._call(quiet=False, tty=True, answer="yes")
        self.assertIsNone(raised)
        raised, _ = self._call(quiet=False, tty=False, answer="yes")
        self.assertIsNotNone(raised)
        self.assertIn("no terminal", str(raised))
        raised, _ = self._call(quiet=False, tty=True, answer="")
        self.assertIsNotNone(raised)
        self.assertTrue(self.asked)

    def test_decrypt_routes_every_no_verdict_case_through_it(self):
        source = inspect.getsource(crypt_core.decrypt_file)
        self.assertEqual(source.count("_integrity_check_gave_no_verdict("), 2)
        self.assertNotIn("Proceeding with decryption...", source)
        self.assertNotIn("integrity plugin not configured", source)


class TestOnlyLiteralVerdictsCount(unittest.TestCase):
    """gitlab#419: true is a pass; on the 1.4 line a false, missing or falsy
    verdict is a mismatch as in release 1.4.9; everything else is no verdict."""

    HASH = "ab" * 32

    def _verify(self, answer):
        plugin = integrity_plugin.IntegrityPlugin.__new__(integrity_plugin.IntegrityPlugin)
        with mock.patch.object(plugin, "_make_request", return_value=answer, create=True):
            return plugin.verify("file-id", self.HASH)

    def test_literal_true_and_false(self):
        self.assertEqual(self._verify({"match": True}), (True, {"match": True}))
        match, details = self._verify({"match": False, "warning": "changed"})
        self.assertIs(match, False)
        self.assertEqual(details["warning"], "changed")

    def test_a_missing_or_falsy_verdict_is_a_mismatch_as_in_release_1_4_9(self):
        """1.4 line only. Release 1.4.9 tested the truth of "match": null, 0,
        an empty value or no member at all was a mismatch (prompt, abort by
        default). As "no verdict" those answers only warned here."""
        for answer in (
            {"match": None},
            {"match": 0},
            {"match": ""},
            {"match": []},
            {},
            {"warning": "x"},
        ):
            with self.subTest(answer=answer):
                match, details = self._verify(answer)
                self.assertIs(match, False)
                self.assertEqual(details, answer)

    def test_a_falsy_verdict_aborts_a_decryption_that_is_not_confirmed(self):
        import inspect

        from openssl_encrypt.modules import crypt_core

        source = inspect.getsource(inspect.unwrap(crypt_core.decrypt_file))
        check = source.index("match, details = plugin.verify(file_id, current_hash)")
        block = source[check : check + 1600]
        self.assertIn("if match:", block)
        self.assertIn("INTEGRITY VERIFICATION FAILED", block)
        self.assertIn("raise IntegrityVerificationError", block)

    def test_everything_else_is_no_verdict(self):
        for answer in (
            {"match": "false"},
            {"match": "true"},
            {"match": 1},
            {"match": [0]},
            ["match", True],
            [{"match": True}],
            "true",
            None,
            7,
        ):
            with self.subTest(answer=answer):
                with self.assertRaises(integrity_plugin.IntegrityPluginError):
                    self._verify(answer)

    def test_decrypt_sends_an_error_of_the_plugin_to_the_no_verdict_handling(self):
        source = inspect.getsource(crypt_core.decrypt_file)
        verify = source.index("plugin.verify(file_id, current_hash)")
        handler = source.index("except Exception as e:", verify)
        self.assertIn("_integrity_no_verdict = ", source[handler : handler + 200])

    def test_the_servers_warning_is_escaped_before_it_is_shown(self):
        source = inspect.getsource(crypt_core.decrypt_file)
        start = source.index("warning_msg = ")
        self.assertIn("sanitize_for_display(", source[start : start + 200])


if __name__ == "__main__":
    unittest.main()
