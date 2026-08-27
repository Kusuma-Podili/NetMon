"""
API Route Handlers: Network Topology & Graph Calculations
"""

from __future__ import annotations
from typing import Dict, Any, Tuple
from netmonitor.storage.repository import StorageRepository
from netmonitor.engine.topology_engine import TopologyEngine


class TopologyRoutes:
    @staticmethod
    def handle_get_graph(repo: StorageRepository) -> Tuple[int, Dict[str, Any]]:
        devices = repo.list_devices()
        links = repo.list_topology_links()
        engine = TopologyEngine()
        graph = engine.build_graph(devices, links)

        nodes_data = [
            {
                "id": n.id,
                "label": n.label,
                "ip": n.ip_address,
                "type": n.device_type,
                "layer": n.layer,
                "status": n.status,
                "cpu": n.cpu_utilization,
                "memory": n.memory_utilization,
                "x": n.x,
                "y": n.y,
            }
            for n in graph.nodes.values()
        ]

        links_data = [
            {
                "id": l.id,
                "source": l.source,
                "sourcePort": l.source_port,
                "target": l.target,
                "targetPort": l.target_port,
                "speed": l.speed_bps,
                "status": l.status,
                "latency": l.latency_ms,
                "utilization": l.utilization_pct,
                "type": l.link_type,
            }
            for l in graph.links.values()
        ]

        return 200, {
            "success": True,
            "data": {
                "nodes": nodes_data,
                "links": links_data,
            },
        }

    @staticmethod
    def handle_shortest_path(repo: StorageRepository, query_params: Dict[str, str]) -> Tuple[int, Dict[str, Any]]:
        src = query_params.get("source")
        dst = query_params.get("target")
        if not src or not dst:
            return 400, {"success": False, "error": "source and target query parameters required"}

        devices = repo.list_devices()
        links = repo.list_topology_links()
        engine = TopologyEngine()
        graph = engine.build_graph(devices, links)
        path, cost = graph.dijkstra_shortest_path(src, dst)

        return 200, {
            "success": True,
            "data": {
                "source": src,
                "target": dst,
                "path": path,
                "hop_count": max(0, len(path) - 1),
                "total_latency_ms": round(cost, 3) if cost != float("inf") else None,
            },
        }

    @staticmethod
    def handle_spanning_tree(repo: StorageRepository) -> Tuple[int, Dict[str, Any]]:
        devices = repo.list_devices()
        links = repo.list_topology_links()
        engine = TopologyEngine()
        graph = engine.build_graph(devices, links)
        stp_data = graph.calculate_spanning_tree()

        return 200, {
            "success": True,
            "data": stp_data,
        }
