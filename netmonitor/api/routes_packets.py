"""
API Route Handlers: Packet Captures & DPI Dissections
"""

from __future__ import annotations
from typing import Dict, Any, Tuple
from netmonitor.storage.repository import StorageRepository


class PacketRoutes:
    @staticmethod
    def handle_list_packets(repo: StorageRepository, query_params: Dict[str, str]) -> Tuple[int, Dict[str, Any]]:
        limit = int(query_params.get("limit", 100))
        proto_filter = query_params.get("protocol")
        packets = repo.list_packets(limit=limit, proto_filter=proto_filter)
        return 200, {
            "success": True,
            "count": len(packets),
            "data": [p.to_dict() for p in packets],
        }
