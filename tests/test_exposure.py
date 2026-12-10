import importlib
import json
import os
import tempfile
import unittest

import exposure


def _scan(server=None, headers=None, final_url="https://www.example.com/", webforms=False, measured=True):
    all_headers = dict(headers or {})
    if server:
        all_headers["Server"] = server
    return {
        "http_deep": {"success": measured, "all_headers": all_headers, "final_url": final_url,
                      "body_fingerprint": {"aspnet_webforms": webforms}},
        "http_headers": {"success": measured},
    }


class NemesIISTests(unittest.TestCase):
    """Nothing outside a server can tell a patched IIS from an unpatched one,
    and the only published test is the exploit. What the page can say is
    which domains are within reach: IIS with ASP.NET Framework."""

    def test_asp_net_framework_is_within_reach(self):
        for results in (
            _scan("Microsoft-IIS/10.0", {"X-AspNet-Version": "4.0.30319"}),
            _scan(None, {"Set-Cookie": "ASP.NET_SessionId=abc; path=/; HttpOnly"}),
            _scan("Microsoft-IIS/10.0", final_url="https://www.example.com/default.aspx"),
            _scan(None, webforms=True),
        ):
            with self.subTest(results=results):
                self.assertEqual(exposure.nemesiis(results)["state"], exposure.IN_SCOPE)

    def test_iis_alone_is_possible_not_certain(self):
        # IIS sends X-Powered-By: ASP.NET by default, with or without ASP.NET.
        verdict = exposure.nemesiis(_scan("Microsoft-IIS/10.0", {"X-Powered-By": "ASP.NET"}))
        self.assertEqual(verdict["state"], exposure.POSSIBLE)

    def test_asp_net_core_is_not_counted(self):
        self.assertEqual(exposure.nemesiis(_scan("Kestrel"))["state"], exposure.NOT_SEEN)

    def test_nothing_seen_is_not_called_unaffected(self):
        verdict = exposure.nemesiis(_scan("cloudflare"))
        self.assertEqual(verdict["state"], exposure.NOT_SEEN)
        self.assertIn("CDN", " ".join(verdict["evidence"]))

    def test_no_web_response_is_not_measured(self):
        # Not measured is kept apart from not seen (CLAUDE.md, Reporting).
        self.assertEqual(exposure.nemesiis(_scan("Microsoft-IIS/10.0", measured=False))["state"],
                         exposure.NOT_MEASURED)
        self.assertEqual(exposure.nemesiis({})["state"], exposure.NOT_MEASURED)

    def test_the_overview_puts_the_urgent_rows_first_and_counts_them(self):
        overview = exposure.evaluate("nemesiis", [
            {"domain": "b.example.com", "scan_id": 1, "results": _scan("nginx")},
            {"domain": "a.example.com", "scan_id": 2, "results": _scan("Microsoft-IIS/10.0")},
            {"domain": "c.example.com", "scan_id": 3, "results": _scan(None, {"X-AspNet-Version": "4.0.30319"})},
        ])
        self.assertEqual([r["domain"] for r in overview["rows"]],
                         ["c.example.com", "a.example.com", "b.example.com"])
        self.assertEqual(overview["counts"], {"in_scope": 1, "possible": 1, "not_seen": 1, "not_measured": 0})
        self.assertIn("not measured", overview["patch_level"])


class ExposurePageTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        os.environ["DOMAINLENS_DB"] = os.path.join(self.tempdir.name, "exposure.db")
        os.environ["DOMAINLENS_DISABLE_SCHEDULER"] = "1"
        import db
        import app
        self.db = importlib.reload(db)
        self.db.init_db()
        self.app = importlib.reload(app)
        self.client = self.app.app.test_client()

    def tearDown(self):
        self.tempdir.cleanup()
        for key in ("DOMAINLENS_DB", "DOMAINLENS_DISABLE_SCHEDULER"):
            os.environ.pop(key, None)

    def _store(self, domain, results):
        with self.db._lock, self.db._connect() as conn:
            conn.execute("INSERT INTO scans (domain, created_at, data) VALUES (?, ?, ?)",
                         (domain, "2026-12-10T10:00:00+00:00", json.dumps(results)))

    def test_only_the_newest_scan_of_a_domain_counts(self):
        self._store("shop.example.com", _scan("Microsoft-IIS/10.0", {"X-AspNet-Version": "4.0.30319"}))
        self._store("shop.example.com", _scan("nginx"))  # moved off IIS since
        data = self.client.get("/api/exposure").get_json()
        self.assertEqual([(r["domain"], r["state"]) for r in data["rows"]],
                         [("shop.example.com", "not_seen")])

    def test_the_page_lists_the_domain_and_says_the_patch_level_is_not_measured(self):
        self._store("shop.example.com", _scan("Microsoft-IIS/10.0", {"X-AspNet-Version": "4.0.30319"}))
        page = self.client.get("/monitoring/exposure")
        self.assertEqual(page.status_code, 200)
        html = page.get_data(as_text=True)
        self.assertIn("shop.example.com", html)
        self.assertIn("Within reach", html)
        self.assertIn("Not measured", html)
        self.assertIn('href="/monitoring/exposure"', html)

    def test_an_unknown_profile_is_refused(self):
        self.assertEqual(self.client.get("/api/exposure?profile=nope").status_code, 404)


if __name__ == "__main__":
    unittest.main()
