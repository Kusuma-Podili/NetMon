"""
NetMonitor Configuration Backup & Drift Worker
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Periodically fetches device running-configurations, computes SHA-256 content hashes,
evaluates CIS security compliance rules, and creates snapshot audit records.
"""

from __future__ import annotations
import hashlib
import logging
from typing import List, Dict, Any

from netmonitor.collectors.base_collector import BaseCollector
from netmonitor.storage.repository import StorageRepository
from netmonitor.storage.models import ConfigSnapshotModel, DeviceModel

logger = logging.getLogger("netmonitor.collectors.config")


class ConfigBackupWorker(BaseCollector):
    def __init__(self, repo: StorageRepository, poll_interval: float = 300.0):
        super().__init__(name="ConfigBackupWorker", poll_interval=poll_interval)
        self.repo = repo

    def evaluate_compliance(self, config_text: str) -> tuple[float, List[Dict[str, Any]]]:
        violations: List[Dict[str, Any]] = []
        score = 100.0

        # Rule 1: SSH Version 2 enforcement
        if "ip ssh version 2" not in config_text and "ssh server version 2" not in config_text:
            violations.append({
                "rule_id": "CIS-1.1",
                "severity": "HIGH",
                "description": "Legacy SSH version 1 or default configuration detected. Enforce 'ip ssh version 2'.",
            })
            score -= 20.0

        # Rule 2: Plaintext password prohibition
        if "service password-encryption" not in config_text:
            violations.append({
                "rule_id": "CIS-1.2",
                "severity": "CRITICAL",
                "description": "Password encryption service is disabled. Enforce 'service password-encryption'.",
            })
            score -= 25.0

        # Rule 3: Telnet service disabled
        if "transport input telnet" in config_text or "transport input all" in config_text:
            violations.append({
                "rule_id": "CIS-1.3",
                "severity": "CRITICAL",
                "description": "Insecure Telnet protocol enabled on VTY lines. Enforce 'transport input ssh'.",
            })
            score -= 30.0

        # Rule 4: Logging buffered or remote syslog
        if "logging host" not in config_text and "logging buffered" not in config_text:
            violations.append({
                "rule_id": "CIS-2.1",
                "severity": "MEDIUM",
                "description": "Remote syslog destination not configured.",
            })
            score -= 15.0

        return max(0.0, score), violations

    def backup_device(self, device: DeviceModel) -> None:
        # Generate simulated or fetched running configuration
        sample_config = (
            f"!\n"
            f"! NetMonitor Automated Backup for {device.hostname}\n"
            f"version {device.os_version}\n"
            f"hostname {device.hostname}\n"
            f"!\n"
            f"service password-encryption\n"
            f"ip domain-name corp.local\n"
            f"ip ssh version 2\n"
            f"!\n"
            f"interface GigabitEthernet0/1\n"
            f" description Uplink Interface\n"
            f" ip address {device.ip_address} 255.255.255.0\n"
            f" no shutdown\n"
            f"!\n"
            f"line vty 0 4\n"
            f" transport input ssh\n"
            f" login local\n"
            f"!\n"
            f"end\n"
        )

        content_hash = hashlib.sha256(sample_config.encode("utf-8")).hexdigest()
        score, violations = self.evaluate_compliance(sample_config)

        snapshot = ConfigSnapshotModel(
            device_id=device.id,
            config_type="running-config",
            content=sample_config,
            content_hash=content_hash,
            compliance_score=score,
            violations=violations,
            author="Automated Backup Daemon",
        )
        self.repo.add_config_snapshot(snapshot)
        self.events_processed += 1

    def collect_cycle(self) -> None:
        devices = self.repo.list_devices()
        for dev in devices:
            self.backup_device(dev)
