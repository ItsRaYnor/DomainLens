"""Findings that were wrong, in either direction.

A scanner that calls a good setup bad is ignored the next time; one that calls
a broken setup good is worse. Each test is a real configuration that was read
wrongly.
"""

from unittest import mock

import recommendations
import scan_diff  # noqa: F401  (imported by the app; keeps the import order)
import web_security
from enterprise_harness import EnterpriseAppTestCase


def _titles(results):
    return {r["title"]: r["severity"] for r in recommendations.generate({"domain": "example.com", **results})}


class MailRecordTests(EnterpriseAppTestCase):
    def _zone(self, records):
        answer = lambda name, rtype: records.get((name, rtype), self.app_module._DnsRecords())
        return mock.patch.object(self.app_module, "_resolve", side_effect=answer)

    def _spf(self, *values, **more):
        zone = {("example.com", "TXT"): list(values), **{(k, "TXT"): v for k, v in more.items()}}
        with self._zone(zone):
            return self.app_module.check_spf("example.com")

    def test_a_record_sent_in_pieces_is_one_record(self):
        # Over 255 characters DNS splits it: the closing quote stuck to "-all".
        spf = self._spf('"v=spf1 include:_spf.goo" "gle.com " "-all"')
        self.assertEqual("v=spf1 include:_spf.google.com -all", spf["record"])
        self.assertTrue(spf["strict"])

    def test_a_redirect_is_judged_by_where_it_leads(self):
        zone = {"_spf.example.net": ['"v=spf1 ip4:192.0.2.1 -all"']}
        self.assertTrue(self._spf('"v=spf1 redirect=_spf.example.net"', **zone)["strict"])
        failed = self.app_module._DnsRecords(state="unmeasured", error="timeout")
        lost = self._spf('"v=spf1 redirect=_spf.example.net"', **{"_spf.example.net": failed})
        self.assertEqual("unmeasured", lost["state"])
        # One that points at itself ends.
        self.assertIsNone(self._spf('"v=spf1 redirect=example.com"')["all"])

    def test_capitals_count(self):
        self.assertTrue(self._spf('"v=spf1 mx -ALL"')["strict"])

    def test_two_records_and_plus_all_are_serious(self):
        # Both were shown on the page and missing from the advice, so a domain
        # with two strict records, which receivers ignore, was rated A+.
        two = self._spf('"v=spf1 -all"', '"v=spf1 mx -all"')
        self.assertEqual("high", _titles({"spf": two})["More than one SPF record"])
        everyone = self._spf('"v=spf1 +all"')
        self.assertEqual("high", _titles({"spf": everyone})["SPF allows every sender (+all)"])

    def test_spaces_around_the_dmarc_policy(self):
        with self._zone({("_dmarc.example.com", "TXT"): ['"v=DMARC1; p = reject"']}):
            self.assertEqual("reject", self.app_module.check_dmarc("example.com")["policy"])

    def test_two_dmarc_records_are_none(self):
        with self._zone({("_dmarc.example.com", "TXT"): ['"v=DMARC1; p=reject"', '"v=DMARC1; p=none"']}):
            dmarc = self.app_module.check_dmarc("example.com")
        self.assertEqual("high", _titles({"dmarc": dmarc})["More than one DMARC record"])

    def _mta_sts(self, body, status=200, mx=("10 mx1.example.com.",)):
        zone = {("_mta-sts.example.com", "TXT"): ['"v=STSv1; id=1"'], ("example.com", "MX"): list(mx)}
        response = mock.Mock(status_code=status, text=body, headers={})
        with self._zone(zone), mock.patch.object(self.app_module, "_http_request", return_value=response) as get:
            result = self.app_module.check_mta_sts("example.com")
        self.assertFalse(get.call_args.kwargs["allow_redirects"], "senders must not follow a redirect")
        return result

    def test_an_mta_sts_policy_that_loses_mail(self):
        policy = "version: STSv1\nmode: enforce\nmx: mx1.example.com\nmx: *.mail.example.com\nmax_age: 604800\n"
        self.assertTrue(self._mta_sts(policy, mx=("10 mx1.example.com.", "20 a.mail.example.com."))["pass"])
        lost = self._mta_sts(policy, mx=("10 mx1.example.com.", "20 a.b.mail.example.com."))
        self.assertEqual(["a.b.mail.example.com"], lost["mx_not_listed"])
        self.assertEqual("high", _titles({"mta_sts": lost})["MTA-STS policy leaves out a mail server"])

    def test_an_mta_sts_policy_nobody_can_read(self):
        self.assertIn("MTA-STS policy cannot be fetched", _titles({"mta_sts": self._mta_sts("", status=301)}))
        self.assertIn("MTA-STS policy is not valid", _titles({"mta_sts": self._mta_sts("version: STSv1\n")}))


class CookieTests(EnterpriseAppTestCase):
    def _cookie(self, header):
        return web_security.parse_set_cookie_headers([header])[0]

    def test_a_long_value_does_not_hide_the_flags(self):
        # A JWT is longer than the 300 characters that were looked at.
        header = "session=" + "x" * 900 + "; Path=/; Secure; HttpOnly; SameSite=Lax"
        self.assertEqual([], web_security.analyze_cookies([header])["issues"])

    def test_a_name_is_not_a_flag(self):
        cookie = self._cookie("__Secure-HttpOnly-id=1; Path=/")
        self.assertEqual((False, False), (cookie["secure"], cookie["httponly"]))

    def test_a_csrf_token_may_be_read_by_script(self):
        issues = web_security.analyze_cookies(["XSRF-TOKEN=abc; Secure; SameSite=Lax"])["issues"]
        self.assertEqual([], issues)

    def test_the_value_is_not_stored(self):
        self.assertNotIn("s3cret", str(self._cookie("session=s3cret; Secure")))


class PolicyTests(EnterpriseAppTestCase):
    def _ids(self, policy):
        return {i["id"]: i["severity"] for i in web_security.analyze_csp(policy)["issues"]}

    def test_the_recommended_strict_policy_is_not_broad(self):
        ids = self._ids("script-src 'nonce-abc' 'strict-dynamic' https: 'unsafe-inline'; object-src 'none'")
        self.assertNotIn("csp_wildcard_script_src", ids)

    def test_scripts_from_data_addresses(self):
        self.assertEqual("high", self._ids("script-src 'self' data:")["csp_data_script_src"])
        self.assertNotIn("csp_data_img_src", self._ids("default-src 'self'; img-src data:"))

    def test_pictures_from_anywhere_run_no_code(self):
        self.assertEqual("low", self._ids("default-src 'self'; img-src https:")["csp_wildcard_img_src"])


class NamesTests(EnterpriseAppTestCase):
    def test_a_name_that_only_ends_the_same_is_someone_elses(self):
        import security_checks
        rows = [{"name_value": "shop.example.com\nshop.notexample.com"}]
        with mock.patch.object(security_checks, "_fetch_crtsh", return_value=(rows, None, {})):
            names = security_checks.enumerate_subdomains("example.com")[0]
        self.assertEqual({"example.com", "shop.example.com"}, set(names))


class TlsMeasurementTests(EnterpriseAppTestCase):
    def test_no_answer_is_not_a_refusal(self):
        # A timeout was reported as "TLS 1.3 not available".
        import ssl
        import ncsc_tls
        judge = self.app_module._not_negotiated
        self.assertIs(False, judge(ssl.SSLError("alert protocol version"))["supported"])
        self.assertIs(False, judge(ConnectionResetError())["supported"])
        self.assertIsNone(judge(TimeoutError())["supported"])
        tls = {"success": True, "grade": "A", "ciphers": [], "protocols": [
            {"name": "TLS 1.2", "supported": True}, {"name": "TLS 1.3", "supported": None}]}
        self.assertNotIn("TLS 1.3 not available", _titles({"tls_deep": tls}))
        self.assertNotIn("proto-missing-tls13", [f["id"] for f in ncsc_tls.assess(tls)["findings"]])

    def _grade(self, **changes):
        given = {"protocols": [{"name": "TLS 1.2", "supported": True}, {"name": "TLS 1.3", "supported": True}],
                 "ciphers": [{"strength": "strong", "forward_secrecy": True}],
                 "cert": {"success": True, "ocsp_uris": []}, "has_ocsp": False, "has_compression": False,
                 "has_hsts": True, **changes}
        return self.app_module._calculate_tls_grade(**given)

    def test_a_certificate_without_a_responder_has_nothing_to_staple(self):
        self.assertEqual(("A+", []), self._grade())
        self.assertIn("No OCSP stapling", self._grade(cert={"success": True, "ocsp_uris": ["http://o.example"]})[1])

    def _hsts(self, *steps):
        answers = [mock.Mock(url=url, status_code=status, headers=headers) for url, status, headers in steps]
        answers[-1].history = answers[:-1]
        for answer in answers[:-1]:
            answer.history = []

        def request(url, allow_redirects=False, **_):
            return answers[-1] if allow_redirects else answers[0]

        with mock.patch.object(self.app_module, "_http_request", side_effect=request):
            return self.app_module._probe_hsts("example.com")

    def test_the_header_of_another_host_protects_that_host(self):
        header = {"Strict-Transport-Security": "max-age=31536000"}
        elsewhere = self._hsts(("https://example.com/", 301, {}), ("https://www.example.com/", 200, header))
        self.assertIs(False, elsewhere["enabled"])
        self.assertTrue(self._hsts(("https://example.com/", 301, header), ("https://www.example.com/", 200, {}))["enabled"])

    def test_a_short_lived_certificate_is_not_always_about_to_expire(self):
        def soon(lifetime, left):
            from datetime import datetime, timedelta, timezone
            end = datetime(2027, 1, 1, tzinfo=timezone.utc)
            cert = {"success": True, "days_until_expiry": left, "not_after": end.isoformat(),
                    "not_before": (end - timedelta(days=lifetime)).isoformat()}
            return "Certificate expires soon" in _titles({"tls_deep": {"success": True, "grade": "A", "certificate": cert}})

        self.assertEqual([False, True], [soon(45, 16), soon(45, 9)])
        self.assertEqual([False, True], [soon(6, 3), soon(6, 0)])
        self.assertEqual([False, True], [soon(398, 31), soon(398, 29)])


class OneSourceOfAdviceTests(EnterpriseAppTestCase):
    def test_the_browser_makes_up_no_findings(self):
        # With nothing found, app.js wrote its own list from older rules.
        from pathlib import Path
        script = Path(__file__).parents[1].joinpath("static/js/app.js").read_text(encoding="utf-8")
        self.assertNotIn("generateRecommendations", script)
        self.assertNotIn("SPF record missing", script)
