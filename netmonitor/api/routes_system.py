"""
API Route Handlers: System Health, Collector Diagnostics & Syslog Logs
"""

from __future__ import annotations
import time
import os
import platform
from typing import Dict, Any, Tuple
from netmonitor.version import __version__, __app_name__
from netmonitor.storage.repository import StorageRepository


class SystemRoutes:
    @staticmethod
    def handle_health() -> Tuple[int, Dict[str, Any]]:
        return 200, {
            "status": "healthy",
            "app": __app_name__,
            "version": __version__,
            "timestamp": time.time(),
            "python_version": platform.python_version(),
            "system": platform.system(),
        }

    @staticmethod
    def handle_syslog_logs(repo: StorageRepository, query_params: Dict[str, str]) -> Tuple[int, Dict[str, Any]]:
        limit = int(query_params.get("limit", 100))
        severity = int(query_params.get("severity")) if "severity" in query_params else None
        messages = repo.list_syslog_messages(limit=limit, severity=severity)
        return 200, {
            "success": True,
            "count": len(messages),
            "data": [m.to_dict() for m in messages],
        }
