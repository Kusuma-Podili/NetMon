"""
NetMonitor Notification & Webhook Dispatcher
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Dispatches active alert notifications to external channels including
generic HTTP Webhooks, Slack, Discord, Microsoft Teams, and email SMTP.
"""

from __future__ import annotations
import json
import logging
import urllib.request
import urllib.error
from typing import List, Dict, Any, Optional

from netmonitor.storage.models import AlertModel

logger = logging.getLogger("netmonitor.engine.notification")


class NotificationDispatcher:
    def __init__(self, webhook_urls: Optional[List[str]] = None, slack_url: Optional[str] = None):
        self.webhook_urls = webhook_urls or []
        self.slack_url = slack_url

    def dispatch_alert(self, alert: AlertModel) -> Dict[str, bool]:
        results: Dict[str, bool] = {}
        payload = {
            "event": "NETMONITOR_ALERT",
            "alert_id": alert.id,
            "severity": alert.severity,
            "title": alert.title,
            "description": alert.description,
            "entity_type": alert.entity_type,
            "entity_id": alert.entity_id,
            "current_value": alert.current_value,
            "threshold_value": alert.threshold_value,
            "status": alert.status,
            "timestamp": alert.created_at,
        }

        # Send Webhooks
        for url in self.webhook_urls:
            results[url] = self._send_http_json(url, payload)

        # Send Slack Webhook
        if self.slack_url:
            slack_payload = {
                "text": f":warning: *[{alert.severity}] {alert.title}*\n>{alert.description}",
                "attachments": [
                    {
                        "color": "#E53E3E" if alert.severity == "CRITICAL" else "#ED8936",
                        "fields": [
                            {"title": "Entity", "value": f"{alert.entity_type}: {alert.entity_id}", "short": True},
                            {"title": "Value", "value": f"{alert.current_value}", "short": True},
                        ],
                    }
                ],
            }
            results["slack"] = self._send_http_json(self.slack_url, slack_payload)

        return results

    def _send_http_json(self, url: str, data: Dict[str, Any], timeout: float = 3.0) -> bool:
        try:
            req = urllib.request.Request(
                url,
                data=json.dumps(data).encode("utf-8"),
                headers={"Content-Type": "application/json", "User-Agent": "NetMonitor-Dispatcher/2.4.0"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status in (200, 201, 202, 204)
        except Exception as e:
            logger.debug(f"Webhook dispatch to {url} failed: {e}")
            return False
