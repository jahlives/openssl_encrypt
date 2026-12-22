#!/usr/bin/env python3
"""gitlab#419: an e-mail address or fingerprint reaches the keyserver lookup.

KeyResolver.resolve looked the identifier up as a local identity NAME first;
the name rule refuses "@" and ":", so an address or a fingerprint ended the
resolution with an error before the keyserver was asked.
"""

import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from openssl_encrypt.modules.identity import Identity, IdentityStore
from openssl_encrypt.modules.key_bundle import PublicKeyBundle
from openssl_encrypt.modules.key_resolver import KeyNotFoundError, KeyResolver, TrustDeclinedError


def _bundle(name, email):
    identity = Identity.generate(name, email, "passphrase for the resolver test 419")
    return PublicKeyBundle.from_identity(identity)


class TestResolverReachesTheKeyserver(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.alice = _bundle("alice", "alice@example.com")
        cls.other = _bundle("alice-backup", "alice.backup@example.com")

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.store = IdentityStore(base_path=Path(self.tmp) / "store")
        self.plugin = mock.Mock()
        self.prompted = []

    def _resolver(self, answer=True):
        def trust(bundle):
            self.prompted.append(bundle)
            return answer

        return KeyResolver(self.store, self.plugin, trust_callback=trust)

    def test_address_and_fingerprint_are_looked_up_on_the_keyserver(self):
        for identifier in (
            "alice@example.com",
            "ALICE@example.com",
            self.alice.fingerprint,
            self.alice.fingerprint.upper(),
        ):
            with self.subTest(identifier=identifier):
                shutil.rmtree(Path(self.tmp) / "store", ignore_errors=True)
                self.store = IdentityStore(base_path=Path(self.tmp) / "store")
                self.plugin.reset_mock()
                self.prompted.clear()
                self.plugin.fetch_key.return_value = self.alice
                identity = self._resolver().resolve(identifier)
                self.plugin.fetch_key.assert_called_once_with(identifier)
                self.assertEqual(identity.fingerprint, self.alice.fingerprint)
                self.assertEqual(len(self.prompted), 1)
                self.assertIsNotNone(self.store.get_by_name("alice", load_private_keys=False))

    def test_the_checks_of_the_keyserver_path_still_apply(self):
        # a bundle for another identity: refused before the trust prompt
        self.plugin.fetch_key.return_value = self.other
        with self.assertRaises(KeyNotFoundError):
            self._resolver().resolve("alice@example.com")
        self.assertEqual(self.prompted, [])
        # the user's "no" is a "no"
        self.plugin.fetch_key.return_value = self.alice
        with self.assertRaises(TrustDeclinedError):
            self._resolver(answer=False).resolve("alice@example.com")
        self.assertIsNone(self.store.get_by_name("alice", load_private_keys=False))

    def test_a_known_fingerprint_is_answered_locally(self):
        self.store.add_identity(self.alice.to_identity(), passphrase=None, overwrite=False)
        identity = self._resolver().resolve(self.alice.fingerprint.upper())
        self.assertEqual(identity.name, "alice")
        self.plugin.fetch_key.assert_not_called()

    def test_reload_by_name_must_give_the_fingerprint_asked_for(self):
        """With private keys the match is reloaded by name; a name that leads to
        another identity (own identity shadowing a contact) must not be returned."""
        self.store.add_identity(self.alice.to_identity(), passphrase=None, overwrite=False)
        impostor = self.other.to_identity()
        with mock.patch.object(self.store, "get_by_name", return_value=impostor):
            with self.assertRaises(KeyNotFoundError):
                self._resolver().resolve(self.alice.fingerprint, load_private_keys=True)
        with mock.patch.object(self.store, "get_by_name", return_value=None):
            with self.assertRaises(KeyNotFoundError):
                self._resolver().resolve(self.alice.fingerprint, load_private_keys=True)

    def test_names_resolve_as_before(self):
        self.store.add_identity(self.alice.to_identity(), passphrase=None, overwrite=False)
        self.assertEqual(self._resolver().resolve("alice").name, "alice")
        self.plugin.fetch_key.assert_not_called()
        self.plugin.fetch_key.return_value = None
        with self.assertRaises(KeyNotFoundError):
            self._resolver().resolve("nobody")

    def test_nothing_found_without_a_keyserver(self):
        resolver = KeyResolver(self.store, None, trust_callback=lambda bundle: True)
        for identifier in ("alice@example.com", self.alice.fingerprint):
            with self.assertRaises(KeyNotFoundError):
                resolver.resolve(identifier)


if __name__ == "__main__":
    unittest.main()
