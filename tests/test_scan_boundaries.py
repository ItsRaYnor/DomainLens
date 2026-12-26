"""Where a scan may reach, what may come back, and where secrets may go."""

import http.server
import os
import threading
from unittest import mock

import active_scan
import net_guard
from enterprise_harness import EnterpriseAppTestCase

_SETTINGS = {"enabled": True, "delay_seconds": 0, "max_pages_crawled": 0, "include_http": False,
             "max_requests_per_scan": 30, "extra_params": ["next"]}


def _answer(url, status=200, text="<html></html>", **headers):
    return mock.Mock(url=url, status_code=status, text=text, headers=headers)


class ActiveScanTargetTests(EnterpriseAppTestCase):
    def _scan(self, site, **kwargs):
        asked = []

        def get(url, **_):
            asked.append(url)
            return site(url)

        with mock.patch.object(active_scan, "_safe_host", return_value=True), \
                mock.patch.object(net_guard, "get", side_effect=get):
            return active_scan.scan("mine.example", _SETTINGS, **kwargs), asked

    def test_a_site_that_forwards_elsewhere_is_not_attacked_there(self):
        # The probes went to the redirect's destination: a verified domain that
        # forwards to a supplier had the supplier attacked.
        def site(url):
            if "supplier.example" in url:
                return _answer(url)
            return _answer(url, 302, Location="https://supplier.example/shop")

        result, asked = self._scan(site, allowed=lambda host: host == "mine.example")
        self.assertEqual("not_applicable", result["state"])
        self.assertIn("supplier.example", result["detail"])
        self.assertEqual([], [u for u in asked if "supplier.example" in u])

    def test_a_probe_is_not_carried_to_another_host(self):
        def site(url):
            if "next=" in url:
                return _answer(url, 302, Location="https://supplier.example/?q=" + url.split("next=")[1])
            return _answer(url)

        result, asked = self._scan(site)
        self.assertGreater(result["attempts"], 0)
        self.assertEqual([], [u for u in asked if u.startswith("https://supplier.example")])

    def test_a_forward_to_another_host_of_yours_is_tested(self):
        def site(url):
            if url.startswith("https://mine.example"):
                return _answer(url, 301, Location="https://www.mine.example/")
            return _answer(url)

        result, asked = self._scan(site)
        self.assertGreater(result["attempts"], 0)
        self.assertTrue(any("www.mine.example/?next=" in u for u in asked))

    def test_text_that_is_not_a_page_runs_nothing(self):
        def site(url):
            from urllib.parse import unquote_plus
            return _answer(url, text=unquote_plus(url), **{"Content-Type": "application/json"})

        result, _ = self._scan(site)
        self.assertEqual([], [f for f in result["findings"] if f["type"] == "reflected_xss"])


class EndlessAnswerTests(EnterpriseAppTestCase):
    def test_an_answer_that_does_not_end_is_cut_off(self):
        # A scanned site could fill this process's memory: requests reads on
        # for as long as something arrives.
        class Endless(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                try:
                    while True:
                        self.wfile.write(b"x" * 65536)
                except OSError:
                    pass

            def log_message(self, *_):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Endless)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        with mock.patch.dict(os.environ, {"DOMAINLENS_ALLOW_PRIVATE_TARGETS": "true", "NO_PROXY": "127.0.0.1"}), \
                mock.patch.object(net_guard, "MAX_BODY_BYTES", 300_000):
            answer = net_guard.get(f"http://127.0.0.1:{server.server_port}/", timeout=5)
        self.assertTrue(answer.truncated)
        self.assertLess(len(answer.content), 500_000)


class SecretsStayHomeTests(EnterpriseAppTestCase):
    def test_ovh_credentials_go_to_ovh_only(self):
        # An analyst could type any address; the credentials came from the
        # server's own environment.
        self.login_as("user")
        keys = {"OVH_APP_KEY": "a", "OVH_APP_SECRET": "b", "OVH_CONSUMER_KEY": "c"}
        with mock.patch.dict(os.environ, keys), \
                mock.patch.object(self.app_module, "_ovh_request", return_value=[]) as sent:
            for endpoint in ("https://evil.example/1.0", "http://eu.api.ovh.com/1.0",
                             "https://eu.api.ovh.com@evil.example/", "http://169.254.169.254"):
                answer = self.client.post("/api/monitors/import", json={
                    "mode": "ovhcloud", "domain": "example.com", "endpoint": endpoint})
                self.assertEqual(400, answer.status_code)
                self.assertIn("OVHcloud", answer.get_json()["error"])
            sent.assert_not_called()
            self.client.post("/api/monitors/import", json={
                "mode": "ovhcloud", "domain": "example.com", "endpoint": "https://ca.api.ovh.com/1.0"})
            sent.assert_called()

    def test_the_advice_as_csv_runs_no_formula(self):
        import reporting_export
        text = reporting_export.to_csv_advies([{"severity": "low", "title": "=HYPERLINK(1)", "problem": "@x"}])
        self.assertIn("'=HYPERLINK", text)
        self.assertIn("'@x", text)
