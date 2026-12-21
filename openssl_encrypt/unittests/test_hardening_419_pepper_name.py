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
        answer = answers.get(endpoint, PepperError("Server error: Pepper not found"))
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
        for name in ("", ".", "..", "../profile", "a/b", "a\nb", "a\x00", "x" * 256, None, 7, b"n"):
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
        plugin, calls = _plugin({"/peppers/x?y": BLOB})
        if pepper_plugin.PRE_1410_PEPPER_URL_FALLBACK:
            self.assertEqual(plugin.get_pepper("x?y"), b"sealed")
            self.assertEqual(calls, [("GET", "/peppers/x%3Fy"), ("GET", "/peppers/x?y")])
        else:
            with self.assertRaises(PepperError):
                plugin.get_pepper("x?y")
            self.assertEqual(calls, [("GET", "/peppers/x%3Fy")])

    def test_no_second_request_for_ordinary_names_or_network_errors(self):
        plugin, calls = _plugin({})
        with self.assertRaises(PepperError):
            plugin.get_pepper("plain")
        self.assertEqual(len(calls), 1)
        plugin, calls = _plugin({"/peppers/x%3Fy": NetworkError("down")})
        with self.assertRaises(NetworkError):
            plugin.get_pepper("x?y")
        self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
