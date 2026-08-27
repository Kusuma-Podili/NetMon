"""
API Route Handlers: Time-Series Metrics & Analytics
"""

from __future__ import annotations
from typing import Dict, Any, Tuple
from netmonitor.storage.repository import StorageRepository


class MetricsRoutes:
    @staticmethod
    def handle_query_metrics(repo: StorageRepository, query_params: Dict[str, str]) -> Tuple[int, Dict[str, Any]]:
        entity_id = query_params.get("entity_id", "")
        metric_name = query_params.get("metric_name", "cpu")
        limit = int(query_params.get("limit", 100))

        if not entity_id:
            return 400, {"success": False, "error": "entity_id parameter is required"}

        datapoints = repo.query_metrics(entity_id=entity_id, metric_name=metric_name, limit=limit)
        return 200, {
            "success": True,
            "entity_id": entity_id,
            "metric_name": metric_name,
            "count": len(datapoints),
            "data": datapoints,
        }

    @staticmethod
    def handle_metrics_summary(repo: StorageRepository) -> Tuple[int, Dict[str, Any]]:
        devices = repo.list_devices()
        total_devs = len(devices)
        up_devs = sum(1 for d in devices if d.status == "UP")
        avg_cpu = sum(d.cpu_utilization for d in devices) / total_devs if total_devs else 0.0
        avg_mem = sum(d.memory_utilization for d in devices) / total_devs if total_devs else 0.0

        alerts = repo.list_alerts(status="ACTIVE")
        critical_alerts = sum(1 for a in alerts if a.severity == "CRITICAL")

        return 200, {
            "success": True,
            "data": {
                "total_devices": total_devs,
                "devices_up": up_devs,
                "devices_down": total_devs - up_devs,
                "avg_cpu_utilization": round(avg_cpu, 2),
                "avg_memory_utilization": round(avg_mem, 2),
                "active_alerts_total": len(alerts),
                "critical_alerts": critical_alerts,
            },
        }
