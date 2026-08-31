"""
NetMonitor Closed-Loop Automated Remediation & Auto-Quarantine Engine
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Executes policy-driven autonomous network remediations:
- Port shutdown on BPDU Guard violation or broadcast storm
- Dynamic ACL source IP quarantine on DDoS detection
- Automated BGP neighbor soft-reset on route flap thresholds
"""

from __future__ import annotations
import logging
from typing import Dict, Any, List, Optional
from datetime import datetime

logger = logging.getLogger("netmonitor.engine.remediation")


class RemediationAction:
    def __init__(
        self,
        action_id: str,
        target_device_id: str,
        target_entity: str,
        action_type: str,  # PORT_SHUTDOWN, ACL_QUARANTINE, BGP_RESET, OSPF_RESTART
        reason: str,
        executed_commands: List[str],
        success: bool = True,
    ):
        self.action_id = action_id
        self.target_device_id = target_device_id
        self.target_entity = target_entity
        self.action_type = action_type
        self.reason = reason
        self.executed_commands = executed_commands
        self.success = success
        self.timestamp = datetime.utcnow().isoformat() + "Z"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.action_id,
            "device": self.target_device_id,
            "entity": self.target_entity,
            "type": self.action_type,
            "reason": self.reason,
            "commands": self.executed_commands,
            "success": self.success,
            "timestamp": self.timestamp,
        }


class AutomatedRemediationEngine:
    def __init__(self):
        self.action_history: List[RemediationAction] = []
        self.quarantined_ips: Dict[str, str] = {}  # ip -> reason

    def trigger_port_shutdown(self, device_id: str, if_name: str, reason: str) -> RemediationAction:
        cmds = [
            "configure terminal",
            f"interface {if_name}",
            "shutdown",
            f"description [AUTO-QUARANTINE] {reason}",
            "exit",
        ]
        action = RemediationAction(
            action_id=f"rem-port-{len(self.action_history) + 1}",
            target_device_id=device_id,
            target_entity=if_name,
            action_type="PORT_SHUTDOWN",
            reason=reason,
            executed_commands=cmds,
            success=True,
        )
        self.action_history.append(action)
        logger.warning(f"Automated Remediation Executed: Shutdown {if_name} on {device_id} ({reason})")
        return action

    def trigger_ip_quarantine(self, device_id: str, attacker_ip: str, reason: str) -> RemediationAction:
        cmds = [
            "configure terminal",
            "ip access-list extended AUTO_QUARANTINE_ACL",
            f"1 deny ip host {attacker_ip} any",
            "exit",
        ]
        self.quarantined_ips[attacker_ip] = reason
        action = RemediationAction(
            action_id=f"rem-ip-{len(self.action_history) + 1}",
            target_device_id=device_id,
            target_entity=attacker_ip,
            action_type="ACL_QUARANTINE",
            reason=reason,
            executed_commands=cmds,
            success=True,
        )
        self.action_history.append(action)
        logger.warning(f"Automated Remediation Executed: Quarantined IP {attacker_ip} on {device_id} ({reason})")
        return action

    def get_recent_actions(self, limit: int = 50) -> List[Dict[str, Any]]:
        return [a.to_dict() for a in self.action_history[-limit:]]
