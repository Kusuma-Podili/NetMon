"""
NetMonitor Alerting & Escalation Engine
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Evaluates telemetry metrics against customizable threshold rules, handles hysteresis,
alert deduplication windows, suppression, and automated lifecycle state transitions.
"""

from __future__ import annotations
import time
import logging
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, field

from netmonitor.storage.repository import StorageRepository
from netmonitor.storage.models import AlertModel

logger = logging.getLogger("netmonitor.engine.alerting")


@dataclass
class AlertRule:
    id: str
    name: str
    entity_type: str  # device, interface
    metric_name: str
    operator: str  # >, <, >=, <=, ==, !=
    threshold: float
    severity: str  # CRITICAL, MAJOR, MINOR, WARNING, INFO
    duration_seconds: int = 60
    enabled: bool = True
    channels: List[str] = field(default_factory=lambda: ["web", "email"])


class AlertingEngine:
    def __init__(self, repo: StorageRepository, deduplication_window: float = 300.0):
        self.repo = repo
        self.deduplication_window = deduplication_window
        self._rules: List[AlertRule] = []
        self._last_alert_time: Dict[str, float] = {}  # alert_key -> timestamp
        self._init_default_rules()

    def _init_default_rules(self) -> None:
        self._rules = [
            AlertRule(
                id="rule-cpu-high",
                name="Critical CPU Utilization",
                entity_type="device",
                metric_name="cpu",
                operator=">=",
                threshold=90.0,
                severity="CRITICAL",
            ),
            AlertRule(
                id="rule-mem-high",
                name="High Memory Utilization",
                entity_type="device",
                metric_name="memory",
                operator=">=",
                threshold=85.0,
                severity="MAJOR",
            ),
            AlertRule(
                id="rule-rtt-high",
                name="High Ping Latency",
                entity_type="device",
                metric_name="rtt",
                operator=">=",
                threshold=50.0,
                severity="WARNING",
            ),
            AlertRule(
                id="rule-pkt-loss",
                name="Packet Loss Detected",
                entity_type="device",
                metric_name="packet_loss",
                operator=">",
                threshold=5.0,
                severity="MAJOR",
            ),
        ]

    def evaluate_metric(self, entity_type: str, entity_id: str, metric_name: str, value: float) -> Optional[AlertModel]:
        now = time.time()
        for rule in self._rules:
            if not rule.enabled or rule.entity_type != entity_type or rule.metric_name != metric_name:
                continue

            is_triggered = False
            if rule.operator == ">" and value > rule.threshold:
                is_triggered = True
            elif rule.operator == ">=" and value >= rule.threshold:
                is_triggered = True
            elif rule.operator == "<" and value < rule.threshold:
                is_triggered = True
            elif rule.operator == "<=" and value <= rule.threshold:
                is_triggered = True
            elif rule.operator == "==" and value == rule.threshold:
                is_triggered = True
            elif rule.operator == "!=" and value != rule.threshold:
                is_triggered = True

            if is_triggered:
                alert_key = f"{rule.id}:{entity_type}:{entity_id}"
                last_time = self._last_alert_time.get(alert_key, 0.0)

                # Deduplicate if within window
                if now - last_time < self.deduplication_window:
                    continue

                self._last_alert_time[alert_key] = now
                alert = AlertModel(
                    rule_id=rule.id,
                    entity_type=entity_type,
                    entity_id=entity_id,
                    severity=rule.severity,
                    title=f"{rule.name} on {entity_id}",
                    description=f"{metric_name.upper()} value is {value:.2f} {rule.operator} threshold {rule.threshold:.2f}",
                    metric_name=metric_name,
                    current_value=value,
                    threshold_value=rule.threshold,
                    status="ACTIVE",
                )
                self.repo.create_alert(alert)
                logger.info(f"Alert generated: {alert.title} [{alert.severity}]")
                return alert

        return None
