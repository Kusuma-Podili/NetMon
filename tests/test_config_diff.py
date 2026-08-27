"""
Unit Tests: Configuration Drift and CIS Compliance Engine
"""

import unittest
from netmonitor.engine.config_drift_engine import ConfigDriftEngine
from netmonitor.collectors.config_backup_worker import ConfigBackupWorker
from netmonitor.storage.database import DatabaseManager
from netmonitor.storage.repository import StorageRepository


class TestConfigDiff(unittest.TestCase):
    def test_compare_configs(self):
        old_cfg = "hostname core-01\ninterface Gi0/1\n ip address 10.0.0.1 255.255.255.0\n"
        new_cfg = "hostname core-01\ninterface Gi0/1\n ip address 10.0.0.2 255.255.255.0\ninterface Gi0/2\n"

        diff = ConfigDriftEngine.compare_configs(old_cfg, new_cfg)
        self.assertGreater(diff.added_count, 0)
        self.assertIn("10.0.0.2", diff.unified_diff)

    def test_compliance_rule_scoring(self):
        db = DatabaseManager("test_temp_conf.db")
        worker = ConfigBackupWorker(StorageRepository(db))

        # Secure config
        secure_cfg = (
            "hostname rtr-01\n"
            "service password-encryption\n"
            "ip ssh version 2\n"
            "logging buffered 16384\n"
        )
        score_good, violations_good = worker.evaluate_compliance(secure_cfg)
        self.assertGreaterEqual(score_good, 85.0)

        # Insecure config with plaintext and telnet
        insecure_cfg = (
            "hostname rtr-01\n"
            "line vty 0 4\n"
            " transport input telnet\n"
        )
        score_bad, violations_bad = worker.evaluate_compliance(insecure_cfg)
        self.assertLess(score_bad, 60.0)
        self.assertGreater(len(violations_bad), 1)


if __name__ == "__main__":
    unittest.main()
