"""The other tests hash passwords in one round (conftest.py). These two do not:
a hash that became cheap to guess would otherwise pass the whole suite."""

import base64
import hashlib
import unittest
from unittest import mock

import auth
import conftest


class PasswordCostTests(unittest.TestCase):
    def test_a_stored_password_has_the_rounds_it_claims(self):
        with mock.patch.object(hashlib, "pbkdf2_hmac", conftest.REAL_PBKDF2):
            stored = auth.hash_password("Str0ng-Local-Pass!")
            self.assertTrue(auth.verify_password("Str0ng-Local-Pass!", stored))
            self.assertFalse(auth.verify_password("Str0ng-Local-Pass?", stored))
        name, rounds, salt, digest = stored.split("$")
        self.assertEqual("pbkdf2_sha256", name)
        self.assertGreaterEqual(int(rounds), 390000)
        self.assertEqual(hashlib.sha256().digest_size, len(base64.b64decode(digest)))
        self.assertEqual(base64.b64decode(digest), conftest.REAL_PBKDF2(
            "sha256", b"Str0ng-Local-Pass!", base64.b64decode(salt), int(rounds)))

    def test_an_unknown_account_costs_as_much_as_a_known_one(self):
        with mock.patch.object(hashlib, "pbkdf2_hmac", return_value=b"") as hashed:
            auth._dummy_password_verify("x")
        self.assertGreaterEqual(hashed.call_args.args[3], 390000)


if __name__ == "__main__":
    unittest.main()
