"""
NetMonitor Multi-Framework Compliance Audit Runner (CIS, NIST, DISA-STIG, PCI-DSS)
"""

from typing import List, Dict, Any
import re

from netmonitor.engine.compliance_rules.extended.nist_sp800_53 import NIST_SP800_53_RULES
from netmonitor.engine.compliance_rules.extended.disa_stig_network import DISA_STIG_NETWORK_RULES
from netmonitor.engine.compliance_rules.extended.pci_dss_network import PCI_DSS_NETWORK_RULES


class ComplianceAuditRunner:
    @staticmethod
    def audit_device_config(config_text: str, framework: str = "NIST") -> Dict[str, Any]:
        rules = NIST_SP800_53_RULES if framework == "NIST" else (
            DISA_STIG_NETWORK_RULES if framework == "DISA" else PCI_DSS_NETWORK_RULES
        )
        passed = []
        failed = []

        for r in rules:
            regex = r.get("audit_regex", "")
            if regex and re.search(regex, config_text, re.MULTILINE | re.IGNORECASE):
                passed.append(r["control_id"])
            else:
                failed.append(r["control_id"])

        total = len(rules)
        score = (len(passed) / total) * 100.0 if total > 0 else 100.0
        return {
            "framework": framework,
            "score": round(score, 2),
            "passed_controls": len(passed),
            "failed_controls": len(failed),
            "violations": failed[:10],
        }
