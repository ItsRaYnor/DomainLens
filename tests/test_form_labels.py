"""A field without a name is announced as "edit, blank" by a screen reader.

The record type and resolver on the DNS page, the file picker of the WHOIS
batch and the menu button on every page had no name at all, and the severity
of a finding coloured its whole text too faintly to read.
"""

import re
from html.parser import HTMLParser
from pathlib import Path

from enterprise_harness import EnterpriseAppTestCase

_PAGES = ("/", "/tools/ip", "/tools/dns", "/tools/whois", "/tools/versions", "/tools/impersonation", "/monitoring",
          "/monitoring/domains", "/monitoring/domains/changes", "/monitoring/events", "/monitoring/organisation",
          "/reports", "/reports/compare", "/reports/dashboard", "/trends", "/remediate", "/help",
          "/admin/settings", "/admin/users", "/account")


class _Fields(HTMLParser):
    def __init__(self):
        super().__init__()
        self.labelled, self.fields, self._in_label = set(), [], 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "label":
            self._in_label += 1
            self.labelled.add(a.get("for"))
        if tag in ("input", "select", "textarea") and a.get("type") not in ("hidden", "submit", "button"):
            named = self._in_label or any(a.get(k) for k in ("aria-label", "aria-labelledby", "title", "placeholder"))
            self.fields.append((a.get("id") or a.get("name"), bool(named)))

    def handle_endtag(self, tag):
        if tag == "label":
            self._in_label -= 1


class FormLabelTests(EnterpriseAppTestCase):
    def test_every_field_has_a_name(self):
        self.login_as("admin")
        for page in _PAGES:
            answer = self.client.get(page)
            self.assertEqual(200, answer.status_code, page)
            parser = _Fields()
            parser.feed(answer.get_data(as_text=True))
            self.assertTrue(parser.fields, page)
            nameless = [key for key, named in parser.fields if not named and key not in parser.labelled]
            self.assertEqual([], nameless, page)

    def test_the_report_shows_a_date_people_can_read(self):
        # "2026-12-25T16:41:18.471854+00:00" headed every report.
        self.login_as("admin")
        scan_id = self.db.save_scan("good.example", {"domain": "good.example", "spf": {"found": True}})
        html = self.client.get(f"/report/{scan_id}").get_data(as_text=True)
        self.assertRegex(html, r"</strong> \d{4}-\d\d-\d\d \d\d:\d\d UTC</p>")

    def test_the_text_of_a_finding_is_not_in_its_severity_colour(self):
        css = Path(__file__).parents[1].joinpath("static/css/report.css").read_text(encoding="utf-8")
        self.assertRegex(re.sub(r"\s+", " ", css), r'\.rec\[class\*="sev-"\] \{ color: var\(--text\); \}')
