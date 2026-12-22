#!/usr/bin/env python3
"""gitlab#419: a pepper name from a file header is one encoded path segment."""

import base64
import unittest
from unittest import mock

from openssl_encrypt.plugins.pepper import pepper_plugin
from openssl_encrypt.plugins.pepper.pepper_plugin import NetworkError, PepperError, PepperPlugin

BLOB = {"pepper_encrypted": base64.b64encode(b"sealed").decode("ascii")}


def _plugin(answers):
    """A plugin whose requests are recorded; ``answers`` maps endpoint -> dict / exception."""
    plugin = PepperPlugin.__new__(PepperPlugin)
    calls = []

    def request(method, endpoint, json_data=None, totp_code=None):
        calls.append((method, endpoint))
        answer = answers.get(
            endpoint, pepper_plugin.PepperNotFoundError("Server error: Pepper not found")
        )
        if isinstance(answer, Exception):
            raise answer
        return answer

    plugin._make_request = request
    return plugin, calls


class TestPepperEndpoint(unittest.TestCase):
    def test_ordinary_names_are_unchanged(self):
        for name in ("backup", "a1b2c3d4e5f60718", "team.alpha_2-x", "f" * 64):
            self.assertEqual(pepper_plugin._pepper_endpoint(name), "/peppers/" + name)

    def test_everything_else_is_encoded_into_the_one_segment(self):
        self.assertEqual(pepper_plugin._pepper_endpoint("a b"), "/peppers/a%20b")
        self.assertEqual(pepper_plugin._pepper_endpoint("x?y=1#z"), "/peppers/x%3Fy%3D1%23z")
        self.assertEqual(pepper_plugin._pepper_endpoint("50%"), "/peppers/50%25")
        self.assertEqual(pepper_plugin._pepper_endpoint("käse"), "/peppers/k%C3%A4se")

    def test_names_that_cannot_be_a_segment_are_refused_before_a_request(self):
        for name in ("", ".", "..", "../profile", "a/b", "x" * 256, None, 7, b"n"):
            plugin, calls = _plugin({})
            for call in (
                lambda: plugin.get_pepper(name),
                lambda: plugin.update_pepper(name, b"blob"),
                lambda: plugin.delete_pepper(name),
            ):
                with self.subTest(name=name), self.assertRaises(PepperError):
                    call()
            self.assertEqual(calls, [], name)

    def test_get_update_delete_use_the_encoded_segment(self):
        plugin, calls = _plugin({"/peppers/a%20b": BLOB})
        self.assertEqual(plugin.get_pepper("a b"), b"sealed")
        plugin.update_pepper("a b", b"new")
        plugin.delete_pepper("a b")
        self.assertEqual({endpoint for _method, endpoint in calls}, {"/peppers/a%20b"})


class TestRequestFormOfEarlierReleases(unittest.TestCase):
    """Up to 1.4.9 the name went into the URL as it was: "x?y" asked for "x"."""

    def test_exact_name_first(self):
        plugin, calls = _plugin({"/peppers/x%3Fy": BLOB})
        self.assertEqual(plugin.get_pepper("x?y"), b"sealed")
        self.assertEqual(calls, [("GET", "/peppers/x%3Fy")])

    def test_what_1_4_9_requested_is_tried_on_the_1_4_line_only(self):
        for name, exact, legacy in (
            ("x?y", "/peppers/x%3Fy", "/peppers/x"),
            ("x#frag", "/peppers/x%23frag", "/peppers/x"),
            ("a%41b", "/peppers/a%2541b", "/peppers/aAb"),
            ("a%20b?q", "/peppers/a%2520b%3Fq", "/peppers/a%20b"),
        ):
            with self.subTest(name=name):
                plugin, calls = _plugin({legacy: BLOB})
                if pepper_plugin.PRE_1410_PEPPER_URL_FALLBACK:
                    self.assertEqual(plugin.get_pepper(name), b"sealed")
                    self.assertEqual(calls, [("GET", exact), ("GET", legacy)])
                else:
                    with self.assertRaises(PepperError):
                        plugin.get_pepper(name)
                    self.assertEqual(calls, [("GET", exact)])

    def test_the_fallback_never_leaves_the_one_segment(self):
        """An encoded separator or dot segment must not come back decoded."""
        for name in ("%2e%2e", "..%2fprofile", "a%2Fb", "%2e", "?", "#x", "%2f?x"):
            with self.subTest(name=name):
                plugin, calls = _plugin({})
                with self.assertRaises(PepperError):
                    plugin.get_pepper(name)
                for _method, endpoint in calls:
                    self.assertNotIn("/", endpoint[len("/peppers/") :])
                    self.assertNotIn(endpoint, ("/peppers/.", "/peppers/.."))
                self.assertLessEqual(len(calls), 1)

    def test_only_a_not_found_answer_leads_to_the_second_request(self):
        for answer in (
            PepperError("Pepper plugin is disabled in configuration"),
            pepper_plugin.TOTPRequiredError("TOTP required"),
            pepper_plugin.AuthenticationError("forbidden"),
            NetworkError("down"),
        ):
            with self.subTest(answer=type(answer).__name__):
                plugin, calls = _plugin({"/peppers/x%3Fy": answer, "/peppers/x": BLOB})
                with self.assertRaises(type(answer)):
                    plugin.get_pepper("x?y")
                self.assertEqual(calls, [("GET", "/peppers/x%3Fy")])

    def test_no_second_request_for_ordinary_names(self):
        plugin, calls = _plugin({})
        with self.assertRaises(PepperError):
            plugin.get_pepper("plain")
        self.assertEqual(len(calls), 1)
        plugin, calls = _plugin({})
        with self.assertRaises(PepperError):
            plugin.get_pepper("50%")  # decodes to itself: nothing else to ask for
        self.assertEqual(len(calls), 1)

    def test_control_characters_as_1_4_9_requested_them(self):
        """Measured on v1.4.9: "db\\tkey" was requested as /peppers/db%09key, and
        "a\\x85b" as /peppers/a%C2%85b - the same resource the encoded name gives."""
        for name, endpoint in (
            ("db\tkey", "/peppers/db%09key"),
            ("a\x85b", "/peppers/a%C2%85b"),
            ("a\nb", "/peppers/a%0Ab"),
            ("a\x7fb", "/peppers/a%7Fb"),
        ):
            with self.subTest(name=name):
                plugin, calls = _plugin({endpoint: BLOB})
                if pepper_plugin.PEPPER_NAME_CONTROL_CHARACTERS_REFUSED:
                    for call in (
                        lambda: plugin.get_pepper(name),
                        lambda: plugin.update_pepper(name, b"blob"),
                        lambda: plugin.delete_pepper(name),
                    ):
                        with self.assertRaises(PepperError):
                            call()
                    self.assertEqual(calls, [])
                else:
                    self.assertEqual(plugin.get_pepper(name), b"sealed")
                    plugin.update_pepper(name, b"new")
                    plugin.delete_pepper(name)
                    self.assertEqual({e for _m, e in calls}, {endpoint})

    def test_a_separator_behind_the_cut_does_not_end_the_lookup(self):
        """v1.4.9 requested /peppers/x for "x?a/b" (measured); the exact name is no
        single segment, so on the 1.4 line only the rebuilt name is requested."""
        for name in ("x?a/b", "x#a/b", "x?../y"):
            with self.subTest(name=name):
                plugin, calls = _plugin({"/peppers/x": BLOB})
                if pepper_plugin.PRE_1410_PEPPER_URL_FALLBACK:
                    self.assertEqual(plugin.get_pepper(name), b"sealed")
                    self.assertEqual(calls, [("GET", "/peppers/x")])
                else:
                    with self.assertRaises(PepperError):
                        plugin.get_pepper(name)
                    self.assertEqual(calls, [])
        # a separator in FRONT of the cut never was a pepper: refused, no request
        for name in ("a/b?x", "../x?y", "/?x"):
            plugin, calls = _plugin({})
            with self.assertRaises(PepperError):
                plugin.get_pepper(name)
            self.assertEqual(calls, [], name)

    def test_a_404_is_a_not_found_error(self):
        plugin = PepperPlugin.__new__(PepperPlugin)
        plugin.config = mock.Mock(enabled=True, server_url="https://p.example")
        plugin.config.connect_timeout_seconds = 1
        plugin.config.read_timeout_seconds = 1
        for status, kind in ((404, pepper_plugin.PepperNotFoundError), (500, PepperError)):
            response = mock.Mock(status_code=status)
            response.json.return_value = {"detail": "nope"}
            session = mock.Mock()
            session.request.return_value = response
            with mock.patch.object(plugin, "_get_session", return_value=session, create=True):
                with self.assertRaises(kind) as caught:
                    plugin._make_request("GET", "/peppers/x")
            self.assertIs(type(caught.exception), kind)


class TestNotFoundStaysNotFound(unittest.TestCase):
    def test_exact_name_missing_and_nothing_valid_to_fall_back_to(self):
        """ "%2e%2e" is a legal single segment; it is not found; what 1.4.9 would
        have requested ("..") is no pepper name - the answer is "not found"."""
        for name in ("%2e%2e", "a%2Fb", "%2e"):
            with self.subTest(name=name):
                plugin, calls = _plugin({})
                with self.assertRaises(pepper_plugin.PepperNotFoundError) as caught:
                    plugin.get_pepper(name)
                self.assertNotIn("Invalid pepper name", str(caught.exception))
                self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
