import importlib
import os
import pathlib
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

import monitor_alerts

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _dmarc(policy=None, found=True, state="measured"):
    if state != "measured":
        return {"state": state, "found": None, "pass": None}
    if not found:
        return {"state": "measured", "found": False, "pass": False}
    return {"state": "measured", "found": True, "policy": policy or "reject"}


def _spf(found=True):
    return {"state": "measured", "found": found}


def _cert(days):
    return {"tls_deep": {"certificate": {"days_until_expiry": days, "expired": days < 0}}}


MONITOR = {"id": 1, "target": "shop.example.com", "metadata": {}}


class RegressionTests(unittest.TestCase):
    """A removed DMARC record, a weaker policy, a removed SPF record and an
    expiring certificate were all "Observed changes", severity medium. The
    default notification threshold is high, so none of them reached anyone."""

    def test_a_removed_dmarc_record_is_high(self):
        found = monitor_alerts.regressions(MONITOR, {"dmarc": _dmarc(found=False)}, {"dmarc": _dmarc()})
        self.assertEqual(found, [("high", "The DMARC record of shop.example.com was removed")])

    def test_a_weaker_dmarc_policy_is_high(self):
        found = monitor_alerts.regressions(MONITOR, {"dmarc": _dmarc("none")}, {"dmarc": _dmarc("reject")})
        self.assertEqual(found[0][0], "high")
        self.assertIn("from reject to none", found[0][1])

    def test_a_stronger_policy_is_no_regression(self):
        self.assertEqual(monitor_alerts.regressions(
            MONITOR, {"dmarc": _dmarc("reject")}, {"dmarc": _dmarc("none")}), [])

    def test_a_removed_spf_record_is_high(self):
        found = monitor_alerts.regressions(MONITOR, {"spf": _spf(False)}, {"spf": _spf(True)})
        self.assertEqual(found, [("high", "The SPF record of shop.example.com was removed")])

    def test_a_lookup_that_failed_is_not_a_removed_record(self):
        # Could not be measured is never reported as a defect of the domain.
        found = monitor_alerts.regressions(
            MONITOR, {"dmarc": _dmarc(state="unmeasured"), "spf": {"state": "unmeasured", "found": None}},
            {"dmarc": _dmarc(), "spf": _spf(True)})
        self.assertEqual(found, [])

    def test_a_certificate_crossing_the_warning_window_is_reported_once(self):
        crossing = monitor_alerts.regressions(MONITOR, _cert(29), _cert(31))
        self.assertEqual(crossing, [("high", "The certificate of shop.example.com expires in 29 days")])
        self.assertEqual(monitor_alerts.regressions(MONITOR, _cert(28), _cert(29)), [])

    def test_an_expired_certificate_is_critical_even_when_only_presented(self):
        # Verification fails on an expired certificate; its date comes from
        # the certificate the server presented.
        past = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
        now = {"tls_deep": {"certificate": {"success": False, "presented": {"not_after": past}}}}
        found = monitor_alerts.regressions(MONITOR, now, _cert(5))
        self.assertEqual(found[0], ("critical", "The certificate of shop.example.com has expired"))

    def test_the_warning_window_is_set_per_monitor(self):
        monitor = {**MONITOR, "metadata": {"alerts": {"cert_days": 7}}}
        self.assertEqual(monitor_alerts.regressions(monitor, _cert(20), _cert(31)), [])
        self.assertEqual(monitor_alerts.regressions(monitor, _cert(6), _cert(8))[0][0], "high")

    def test_most_severe_first(self):
        results = {"dmarc": _dmarc(found=False), **_cert(-1)}
        previous = {"dmarc": _dmarc(), **_cert(3)}
        self.assertEqual([s for s, _ in monitor_alerts.regressions(MONITOR, results, previous)],
                         ["critical", "high"])


class SettingsTests(unittest.TestCase):
    def test_defaults(self):
        self.assertEqual(monitor_alerts.settings(MONITOR), {"notify": "default", "cert_days": 30})

    def test_invalid_input_is_refused(self):
        for bad in ({"notify": "loud"}, {"cert_days": 0}, {"cert_days": 365}, {"cert_days": "x"}, "high"):
            with self.subTest(bad=bad):
                self.assertIsNotNone(monitor_alerts.parse(bad)[1])

    def test_a_partial_update_keeps_the_rest(self):
        merged, error = monitor_alerts.parse({"notify": "off"}, {"notify": "default", "cert_days": 14})
        self.assertIsNone(error)
        self.assertEqual(merged, {"notify": "off", "cert_days": 14})


class DispatchTests(unittest.TestCase):
    """The notification threshold was one for all monitors."""

    def _dispatch(self, monitor, severity):
        import notifications
        cfg = {"enabled": True, "min_severity": "high", "email_to": [], "smtp_host": "", "smtp_from": ""}
        with mock.patch.object(notifications, "config", return_value=cfg), \
             mock.patch.object(notifications, "_deliver", return_value={"webhook": {"ok": True}}) as deliver, \
             mock.patch.object(notifications, "_unit_routing", return_value=(None, [])):
            notifications.dispatch({"event_type": "scan_changed", "severity": severity,
                                    "summary": "x"}, monitor)
        return deliver.called

    def test_a_muted_monitor_sends_nothing(self):
        muted = {**MONITOR, "metadata": {"alerts": {"notify": "off"}}}
        self.assertFalse(self._dispatch(muted, "critical"))

    def test_a_monitor_can_be_louder_than_the_general_setting(self):
        loud = {**MONITOR, "metadata": {"alerts": {"notify": "medium"}}}
        self.assertTrue(self._dispatch(loud, "medium"))
        self.assertFalse(self._dispatch(MONITOR, "medium"))


class MonitorEventTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ.setdefault("DOMAINLENS_DISABLE_SCHEDULER", "1")
        import app
        cls.app = app

    def test_a_removed_dmarc_record_becomes_a_high_event(self):
        previous = {"domain": "shop.example.com", "dmarc": _dmarc(), "spf": _spf(True)}
        current = {"domain": "shop.example.com", "dmarc": _dmarc(found=False), "spf": _spf(True)}
        monitor = {**MONITOR, "record_type": "A", "last_state_hash": "earlier"}
        _, event = self.app._monitor_event_from_results(monitor, current, {"id": 7, "data": previous})
        self.assertEqual(event["severity"], "high")
        self.assertIn("DMARC record", event["summary"])
        self.assertEqual(event["details"]["regressions"], [event["summary"]])

    def test_without_the_earlier_scan_no_regression_is_claimed(self):
        current = {"domain": "shop.example.com", "dmarc": _dmarc(found=False)}
        monitor = {**MONITOR, "record_type": "A", "last_state_hash": "earlier"}
        _, event = self.app._monitor_event_from_results(monitor, current, None)
        self.assertNotIn("regressions", event["details"])


class ApiAndSchedulerTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        os.environ["DOMAINLENS_DB"] = os.path.join(self.tempdir.name, "alerts.db")
        os.environ["DOMAINLENS_DISABLE_SCHEDULER"] = "1"
        import db
        import app
        self.db = importlib.reload(db)
        self.db.init_db()
        self.app = importlib.reload(app)
        self.client = self.app.app.test_client()
        self.monitor_id = self.db.create_monitor(
            name="shop", domain="example.com", target="shop.example.com", record_type="A",
            record_value=None, source_type="manual", source_label="Manual", provider="manual",
            schedule_minutes=1440, checks=["all"], enabled=True,
            metadata={"scheduler": {"consecutive_failures": 2}})

    def tearDown(self):
        self.tempdir.cleanup()
        for key in ("DOMAINLENS_DB", "DOMAINLENS_DISABLE_SCHEDULER"):
            os.environ.pop(key, None)

    def test_alert_settings_are_saved_and_shown(self):
        resp = self.client.patch(f"/api/monitors/{self.monitor_id}",
                                 json={"alerts": {"notify": "off", "cert_days": 14}})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json()["monitor"]["alerts"], {"notify": "off", "cert_days": 14})
        stored = self.db.get_monitor(self.monitor_id)["metadata"]
        self.assertEqual(stored["scheduler"], {"consecutive_failures": 2}, "the scheduler state was lost")

    def test_invalid_alert_settings_are_refused(self):
        resp = self.client.patch(f"/api/monitors/{self.monitor_id}", json={"alerts": {"notify": "loud"}})
        self.assertEqual(resp.status_code, 400)

    def test_the_scheduler_does_not_undo_a_change_saved_during_a_scan(self):
        # The metadata read before the scan was written back whole afterwards.
        import scheduler
        before_scan = self.db.get_monitor(self.monitor_id)
        self.client.patch(f"/api/monitors/{self.monitor_id}", json={"alerts": {"notify": "off"}})
        scheduler._record_success(self.db, self.monitor_id, dict(before_scan["metadata"]))
        stored = self.db.get_monitor(self.monitor_id)["metadata"]
        self.assertEqual(stored["alerts"]["notify"], "off")
        self.assertEqual(stored["scheduler"]["consecutive_failures"], 0)


class PageTests(unittest.TestCase):
    def test_the_monitor_card_has_an_alerts_editor(self):
        js = ROOT.joinpath("static", "js", "app.js").read_text(encoding="utf-8")
        self.assertIn("toggleAlertsEditor(m, row)", js)
        self.assertIn("alerts: {", js)


if __name__ == "__main__":
    unittest.main()
