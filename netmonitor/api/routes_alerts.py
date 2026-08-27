"""
API Route Handlers: Alerting & Incident Management
"""

from __future__ import annotations
from typing import Dict, Any, Tuple
from netmonitor.storage.repository import StorageRepository


class AlertRoutes:
    @staticmethod
    def handle_list_alerts(repo: StorageRepository, query_params: Dict[str, str]) -> Tuple[int, Dict[str, Any]]:
        status = query_params.get("status")
        severity = query_params.get("severity")
        limit = int(query_params.get("limit", 100))
        alerts = repo.list_alerts(status=status, severity=severity, limit=limit)
        return 200, {
            "success": True,
            "count": len(alerts),
            "data": [a.to_dict() for a in alerts],
        }

    @staticmethod
    def handle_acknowledge_alert(repo: StorageRepository, alert_id: str, payload: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        user = payload.get("user", "admin")
        ok = repo.acknowledge_alert(alert_id, user=user)
        if not ok:
            return 404, {"success": False, "error": f"Alert {alert_id} not found"}
        return 200, {"success": True, "message": f"Alert {alert_id} acknowledged by {user}"}

    @staticmethod
    def handle_resolve_alert(repo: StorageRepository, alert_id: str) -> Tuple[int, Dict[str, Any]]:
        ok = repo.resolve_alert(alert_id)
        if not ok:
            return 404, {"success": False, "error": f"Alert {alert_id} not found"}
        return 200, {"success": True, "message": f"Alert {alert_id} resolved successfully"}
