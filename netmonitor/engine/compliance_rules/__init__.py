"""
NetMonitor CIS Security Benchmark Rule Catalog
"""

from netmonitor.engine.compliance_rules.cis_cisco_ios import CIS_CISCO_IOS_RULES
from netmonitor.engine.compliance_rules.cis_juniper_junos import CIS_JUNIPER_JUNOS_RULES
from netmonitor.engine.compliance_rules.cis_arista_eos import CIS_ARISTA_EOS_RULES

__all__ = ['CIS_CISCO_IOS_RULES', 'CIS_JUNIPER_JUNOS_RULES', 'CIS_ARISTA_EOS_RULES']
