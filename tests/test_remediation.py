"""
Unit Tests: Automated Remediation Engine
"""

import unittest
from netmonitor.engine.remediation_engine import AutomatedRemediationEngine


class TestRemediationEngine(unittest.TestCase):
    def setUp(self):
        self.engine = AutomatedRemediationEngine()

    def test_port_shutdown_remediation(self):
        action = self.engine.trigger_port_shutdown("core-sw01", "GigabitEthernet0/1", "Broadcast storm threshold exceeded")
        self.assertTrue(action.success)
        self.assertEqual(action.action_type, "PORT_SHUTDOWN")
        self.assertIn("shutdown", action.executed_commands)
        self.assertEqual(len(self.engine.get_recent_actions()), 1)

    def test_ip_quarantine_remediation(self):
        action = self.engine.trigger_ip_quarantine("edge-rtr01", "203.0.113.55", "Volumetric DDoS SYN Flood")
        self.assertTrue(action.success)
        self.assertEqual(action.action_type, "ACL_QUARANTINE")
        self.assertIn("203.0.113.55", self.engine.quarantined_ips)


if __name__ == "__main__":
    unittest.main()
