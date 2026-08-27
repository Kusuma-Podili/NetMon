"""
Unit Tests: CIS Security Compliance Benchmark Catalog
"""

import unittest
from netmonitor.engine.compliance_rules import CIS_CISCO_IOS_RULES, CIS_JUNIPER_JUNOS_RULES, CIS_ARISTA_EOS_RULES

class TestComplianceCatalog(unittest.TestCase):
    def test_cisco_ios_rules_count(self):
        self.assertGreaterEqual(len(CIS_CISCO_IOS_RULES), 30)
    def test_juniper_junos_rules_count(self):
        self.assertGreaterEqual(len(CIS_JUNIPER_JUNOS_RULES), 20)
    def test_arista_eos_rules_count(self):
        self.assertGreaterEqual(len(CIS_ARISTA_EOS_RULES), 20)
    def test_rule_schema_validation(self):
        for r in CIS_CISCO_IOS_RULES:
            self.assertIn('rule_id', r)
            self.assertIn('title', r)
            self.assertIn('severity', r)
            self.assertIn('expected_syntax', r)

if __name__ == '__main__':
    unittest.main()
