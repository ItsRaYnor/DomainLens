"""One problem, one message.

A monitor whose scan fails stays due, so it is tried again every minute. Each
try sent a high alert and opened a ServiceNow incident. The periodic summary
was remembered in memory only, so each restart sent it again.
"""

import importlib
import threading
from unittest import mock

import scheduler
from enterprise_harness import EnterpriseAppTestCase


class SchedulerNoiseTests(EnterpriseAppTestCase):
    def test_a_monitor_that_keeps_failing_is_reported_once(self):
        for monitor in self.db.list_monitors():
            self.db.update_monitor(monitor["id"], enabled=False)
        monitor = self.db.create_monitor(name="x", domain="x.example", target="x.example", record_type="A")
        monitor_id = monitor["id"] if isinstance(monitor, dict) else monitor
        notes, broken = [], [True]

        def scan(_monitor):
            if broken[0]:
                raise RuntimeError("no route")
            return {"scan_id": 1, "event": {"event_type": "scan"}}

        def poll():
            self.db.update_monitor(monitor_id, next_scan_at="2020-01-01T00:00:00+00:00")
            scheduler.process_due_monitors(
                db=self.db, scan_monitor_fn=scan, notify_fn=lambda *a: notes.append(a[1]["event_type"]),
                safe_error_fn=str, run_lock=threading.Lock())

        for _ in range(5):
            poll()
        self.assertEqual(["scan_failed"], notes)
        # Once it has worked again, the next failure is news.
        broken[0] = False
        poll()
        broken[0] = True
        poll()
        self.assertEqual(["scan_failed", "scan_failed"], notes)

    def test_a_restart_does_not_send_the_summary_again(self):
        with mock.patch.object(scheduler.domainlens_config, "load_settings") as settings:
            settings.return_value.reporting.return_value = {"digest_enabled": True, "digest_interval_hours": 24}
            self.assertIsNotNone(scheduler.maybe_run_reporting_digest(self.db))
            fresh = importlib.reload(scheduler)
            self.assertIsNone(fresh.maybe_run_reporting_digest(self.db))


class SpfMechanismTests(EnterpriseAppTestCase):
    def test_all_is_read_as_a_word(self):
        # "include:spf-all.example" holds the letters "-all".
        import scan_diff
        self.assertIn("soft fail", scan_diff._spf_all("v=spf1 include:spf-all.example ~all"))
        self.assertIn("accepts any sender", scan_diff._spf_all("v=spf1 all"))
        self.assertIsNone(scan_diff._spf_all("v=spf1 include:spf-all.example"))
