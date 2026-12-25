"""A domain that is not in DNS was rated A+.

The rating counts open findings, and a name that does not exist has only a
note. No findings read as "nothing wrong", so a mistyped or lapsed domain got
the best rating there is, and lifted the share of domains "in order" on the
dashboard. Nothing was measured, so there is no rating to give.
"""

import management
from enterprise_harness import EnterpriseAppTestCase

_GONE = {"not_delegated": {"name": "gone.example", "reason": "nxdomain"}}
_NOTE = [{"severity": "info", "title": "Domain is not in DNS"}]


class NotRatedTests(EnterpriseAppTestCase):
    def _scan(self, domain, **data):
        import db
        return db.save_scan(domain, {"domain": domain, "timestamp": "2026-12-25T10:00:00+00:00", **data})

    def test_nothing_measured_is_no_rating(self):
        posture = management.posture(_NOTE, _GONE)
        self.assertEqual("N/A", posture["rating"])
        self.assertIn("not in DNS", posture["text"])
        self.assertIsNone(management.band("N/A"))

    def test_a_finding_still_counts(self):
        # A dangling CNAME is found on a name that does not resolve.
        self.assertEqual("C", management.posture([{"severity": "high"}], _GONE)["rating"])

    def test_a_clean_domain_that_was_measured_keeps_its_a_plus(self):
        self.assertEqual("A+", management.posture(_NOTE, {"spf": {"found": True}})["rating"])

    def test_the_report_and_the_history_say_so_too(self):
        self.login_as("admin")
        scan_id = self._scan("gone.example", **_GONE)
        html = self.client.get(f"/report/{scan_id}").get_data(as_text=True)
        self.assertIn("rating-na", html)
        self.assertNotIn("rating-aplus", html)
        listed = {s["domain"]: s["rating"] for s in self.client.get("/api/history").get_json()["scans"]}
        self.assertEqual("N/A", listed["gone.example"])

    def test_the_dashboard_leaves_it_out_of_the_share_in_order(self):
        self._scan("gone.example", **_GONE)
        page = management.dashboard(days=30)
        self.assertEqual((1, 0, 0, None), (page["kpis"]["domains"], page["kpis"]["rated"],
                                           page["kpis"]["in_order"], page["kpis"]["in_order_pct"]))
        self.assertEqual(1, management.drill("domains", days=30)["total"])
        self.assertEqual(0, management.drill("rating", "A", days=30)["total"])

    def test_an_a_plus_stored_before_is_worked_out_again(self):
        import db
        scan_id = self._scan("gone.example", **_GONE)
        with db._connect() as conn:
            conn.execute("UPDATE scan_metrics SET rating = 'A+' WHERE scan_id = ?", (scan_id,))
            db._migration_002_unrated_scans(conn)
        self.login_as("admin")
        listed = {s["domain"]: s["rating"] for s in self.client.get("/api/history").get_json()["scans"]}
        self.assertEqual("N/A", listed["gone.example"])
