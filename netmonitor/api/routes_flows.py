"""
API Route Handlers: NetFlow / sFlow / IPFIX Analytics
"""

from __future__ import annotations
from typing import Dict, Any, Tuple
from netmonitor.storage.repository import StorageRepository
from netmonitor.engine.flow_aggregator import FlowAggregator


class FlowRoutes:
    @staticmethod
    def handle_recent_flows(repo: StorageRepository, query_params: Dict[str, str]) -> Tuple[int, Dict[str, Any]]:
        limit = int(query_params.get("limit", 50))
        flows = repo.query_recent_flows(limit=limit)
        return 200, {
            "success": True,
            "count": len(flows),
            "data": [f.to_dict() for f in flows],
        }

    @staticmethod
    def handle_top_talkers(repo: StorageRepository, query_params: Dict[str, str]) -> Tuple[int, Dict[str, Any]]:
        limit = int(query_params.get("limit", 15))
        top_talkers = repo.get_top_talkers(limit=limit)
        return 200, {
            "success": True,
            "count": len(top_talkers),
            "data": top_talkers,
        }

    @staticmethod
    def handle_protocol_distribution(repo: StorageRepository) -> Tuple[int, Dict[str, Any]]:
        distribution = repo.get_protocol_distribution()
        return 200, {
            "success": True,
            "data": distribution,
        }

    @staticmethod
    def handle_conversation_matrix(repo: StorageRepository, query_params: Dict[str, str]) -> Tuple[int, Dict[str, Any]]:
        limit = int(query_params.get("limit", 15))
        flows = repo.query_recent_flows(limit=200)
        matrix = FlowAggregator.aggregate_conversations(flows, top_n=limit)
        return 200, {
            "success": True,
            "data": matrix,
        }
