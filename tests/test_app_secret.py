import glob
import importlib
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest

EXAMPLE = "change-me-openssl-rand-hex-32"


class PublishedExampleKeyTests(unittest.TestCase):
    """The compose files ship DOMAINLENS_SECRET_KEY as "change-me-...". An
    installation started from them unchanged signed its session cookies and
    SCIM tokens with a value anyone can read on GitHub: forge a cookie naming
    an admin, or a SCIM token, and you are in.
    """

    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        os.environ["DOMAINLENS_DB"] = os.path.join(self.tempdir.name, "secret.db")
        os.environ["DOMAINLENS_DISABLE_SCHEDULER"] = "1"
        import db as db_module
        importlib.reload(db_module).init_db()

    def tearDown(self):
        self.tempdir.cleanup()
        for key in ("DOMAINLENS_DB", "DOMAINLENS_DISABLE_SCHEDULER",
                    "DOMAINLENS_SECRET_KEY", "SCIM_TOKEN_SIGNING_KEY"):
            os.environ.pop(key, None)

    def _app(self, key):
        if key is None:
            os.environ.pop("DOMAINLENS_SECRET_KEY", None)
        else:
            os.environ["DOMAINLENS_SECRET_KEY"] = key
        import app as app_module
        return importlib.reload(app_module)

    def test_session_cookies_are_not_signed_with_the_documented_example(self):
        module = self._app(EXAMPLE)
        self.assertNotEqual(module.app.secret_key, EXAMPLE)
        self.assertGreaterEqual(len(module.app.secret_key), 32)

    def test_the_other_documented_example_is_refused_too(self):
        module = self._app("long-random-string")
        self.assertNotEqual(module.app.secret_key, "long-random-string")

    def test_scim_tokens_are_not_signed_with_the_documented_example(self):
        os.environ["DOMAINLENS_SECRET_KEY"] = EXAMPLE
        import scim_oauth
        self.assertNotEqual(scim_oauth._signing_key(), EXAMPLE)

    def test_an_example_scim_key_does_not_fall_through_to_another_example(self):
        os.environ["SCIM_TOKEN_SIGNING_KEY"] = "long-random-string"
        os.environ["DOMAINLENS_SECRET_KEY"] = EXAMPLE
        import scim_oauth
        self.assertNotIn(scim_oauth._signing_key(), {EXAMPLE, "long-random-string"})

    def test_an_operators_own_key_is_still_used(self):
        own = "9f1c2e7a4b6d8e0f1a3c5e7b9d1f3a5c7e9b1d3f5a7c9e1b3d5f7a9c1e3b5d7f"
        module = self._app(own)
        self.assertEqual(module.app.secret_key, own)
        import scim_oauth
        self.assertEqual(scim_oauth._signing_key(), own)

    def test_stored_credentials_stay_readable_and_the_page_says_the_key_is_public(self):
        # Switching the encryption key would lose every stored credential, so
        # encryption keeps the example key -- but must not be called protected.
        os.environ["DOMAINLENS_SECRET_KEY"] = EXAMPLE
        from settings import api_keys
        self.assertEqual(api_keys._key_material(), EXAMPLE)
        self.assertEqual(api_keys.protection_state()["mode"], "public")


_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_OWN = "9f1c2e7a4b6d8e0f1a3c5e7b9d1f3a5c7e9b1d3f5a7c9e1b3d5f7a9c1e3b5d7f"


class OwnKeyAtStartupTests(unittest.TestCase):
    """The compose files came with an example key that worked. Who forgot to
    replace it had every stored password encrypted with a key that is on
    GitHub, and nothing stopped them or told them in time.
    """

    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.db_path = os.path.join(self.tempdir.name, "domainlens.db")
        saved = {key: os.environ.pop(key, None) for key in ("DOMAINLENS_SECRET_KEY", "DOMAINLENS_IN_DOCKER")}
        self.addCleanup(self._restore, saved)

    @staticmethod
    def _restore(saved):
        for key, value in saved.items():
            os.environ.pop(key, None)
            if value is not None:
                os.environ[key] = value

    def _check(self, key, *, docker=True, existing=False):
        import app_secret
        os.environ["DOMAINLENS_SECRET_KEY"] = key
        os.environ["DOMAINLENS_IN_DOCKER"] = "1" if docker else "0"
        if existing:
            conn = sqlite3.connect(self.db_path)
            conn.execute("CREATE TABLE IF NOT EXISTS scans (id INTEGER)")
            conn.close()
        with self.assertLogs("domainlens.app_secret", "ERROR") as logs:
            allowed = app_secret.check_at_startup(self.db_path)
        return allowed, "\n".join(logs.output)

    def test_a_new_installation_without_an_own_key_does_not_start(self):
        for key in ("", "   ", EXAMPLE, EXAMPLE.upper(), "long-random-string"):
            with self.subTest(key=key):
                allowed, log = self._check(key)
                self.assertFalse(allowed)
                self.assertIn("DID NOT START", log)
                self.assertIn("openssl rand -hex 32", log)

    def test_an_existing_installation_is_warned_but_not_stopped_by_an_update(self):
        for key in ("", EXAMPLE):
            with self.subTest(key=key):
                allowed, log = self._check(key, existing=True)
                self.assertTrue(allowed)
                self.assertIn("ACTION NEEDED", log)

    def test_an_own_key_starts_without_a_word(self):
        import app_secret
        os.environ["DOMAINLENS_SECRET_KEY"] = _OWN
        os.environ["DOMAINLENS_IN_DOCKER"] = "1"
        with self.assertNoLogs("domainlens.app_secret"):
            self.assertTrue(app_secret.check_at_startup(self.db_path))

    def test_trying_it_outside_docker_needs_no_key_but_never_takes_an_example(self):
        import app_secret
        os.environ["DOMAINLENS_IN_DOCKER"] = "0"
        self.assertTrue(app_secret.check_at_startup(self.db_path))
        allowed, _log = self._check(EXAMPLE, docker=False)
        self.assertFalse(allowed)

    def test_a_refused_start_is_refused_again_the_next_time(self):
        # Docker restarts the container at once. Reading the settings already
        # makes a database file, and with that the second try, and even the
        # first, passed for an existing installation.
        env = {**os.environ, "DOMAINLENS_DB": self.db_path, "DOMAINLENS_IN_DOCKER": "1",
               "DOMAINLENS_SECRET_KEY": EXAMPLE, "DOMAINLENS_DISABLE_SCHEDULER": "1"}
        for attempt in (1, 2):
            with self.subTest(attempt=attempt):
                done = subprocess.run([sys.executable, os.path.join(_ROOT, "app.py")], env=env, cwd=_ROOT,
                                      capture_output=True, text=True, timeout=120)
                self.assertEqual(done.returncode, 1, done.stderr[-2000:])
                self.assertIn("DID NOT START", done.stderr)

    def test_the_compose_files_hold_no_key_that_works(self):
        files = glob.glob(os.path.join(_ROOT, "docker-compose*.yml"))
        self.assertTrue(files)
        for path in files:
            with self.subTest(file=os.path.basename(path)), open(path, encoding="utf-8") as handle:
                self.assertIn("DOMAINLENS_SECRET_KEY: ${DOMAINLENS_SECRET_KEY:-}\n", handle.read())


if __name__ == "__main__":
    unittest.main()
