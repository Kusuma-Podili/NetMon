"""
API Route Handlers: Configuration Backups & Drift Diffs
"""

from __future__ import annotations
from typing import Dict, Any, Tuple
from netmonitor.storage.repository import StorageRepository
from netmonitor.engine.config_drift_engine import ConfigDriftEngine


class ConfigRoutes:
    @staticmethod
    def handle_get_device_configs(repo: StorageRepository, device_id: str) -> Tuple[int, Dict[str, Any]]:
        configs = repo.get_latest_configs_for_device(device_id, limit=5)
        return 200, {
            "success": True,
            "device_id": device_id,
            "count": len(configs),
            "data": [c.to_dict() for c in configs],
        }

    @staticmethod
    def handle_compare_configs(repo: StorageRepository, payload: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        old_text = payload.get("old_config", "")
        new_text = payload.get("new_config", "")

        diff_result = ConfigDriftEngine.compare_configs(old_text, new_text)

        return 200, {
            "success": True,
            "data": {
                "added_count": diff_result.added_count,
                "removed_count": diff_result.removed_count,
                "unchanged_count": diff_result.unchanged_count,
                "lines": [
                    {
                        "type": l.line_type,
                        "leftNum": l.left_line_num,
                        "leftContent": l.left_content,
                        "rightNum": l.right_line_num,
                        "rightContent": l.right_content,
                    }
                    for l in diff_result.lines
                ],
                "unified_diff": diff_result.unified_diff,
            },
        }
