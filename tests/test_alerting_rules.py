"""
Unit Tests: Alerting Engine and Escalation Rules
"""

import unittest
import os
from netmonitor.storage.database import DatabaseManager
from netmonitor.storage.repository import StorageRepository
from netmonitor.engine.alerting_engine import AlertingEngine


class TestAlertingRules(unittest.TestCase):
    def setUp(self):
        self.db_path = "tests_alert.db"
        if os.path.exists(self.db_path):
            os.remove(self.db_path)
        self.db = DatabaseManager(self.db_path)
        self.repo = StorageRepository(self.db)
        self.alert_engine = AlertingEngine(self.repo, deduplication_window=10.0)

    def tearDown(self):
        if os.path.exists(self.db_path):
            try:
                os.remove(self.db_path)
            except Exception:
                pass

    def test_alert_triggered_and_deduplication(self):
        # CPU >= 90% triggers critical alert
        alert1 = self.alert_engine.evaluate_metric("device", "core-sw01", "cpu", 95.0)
        self.assertIsNotNone(alert1)
        self.assertEqual(alert1.severity, "CRITICAL")
        self.assertEqual(alert1.status, "ACTIVE")

        # Second poll within 10 seconds should be deduplicated (None)
        alert2 = self.alert_engine.evaluate_metric("device", "core-sw01", "cpu", 96.0)
        self.assertIsNone(alert2)

    def test_alert_lifecycle_ack_and_resolve(self):
        alert = self.alert_engine.evaluate_metric("device", "dist-sw01", "rtt", 75.0)
        self.assertIsNotNone(alert)

        # Ack
        ok_ack = self.repo.acknowledge_alert(alert.id, user="operator_alice")
        self.assertTrue(ok_ack)

        alerts = self.repo.list_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].status, "ACKNOWLEDGED")
        self.assertEqual(alerts[0].acknowledged_by, "operator_alice")

        # Resolve
        ok_res = self.repo.resolve_alert(alert.id)
        self.assertTrue(ok_res)
        alerts_resolved = self.repo.list_alerts()
        self.assertEqual(alerts_resolved[0].status, "RESOLVED")


if __name__ == "__main__":
    unittest.main()
