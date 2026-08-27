"""
NetMonitor Network Topology Engine
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Builds in-memory graph representation of devices and interconnecting links,
calculates Dijkstra shortest paths, computes Spanning Tree Protocol (STP) roots,
detects forwarding/blocked loops, and calculates network metrics (degree centrality, diameter).
"""

from __future__ import annotations
import math
import heapq
from typing import Dict, List, Set, Tuple, Optional, Any
from dataclasses import dataclass, field

from netmonitor.storage.models import DeviceModel, TopologyLinkModel


@dataclass
class TopologyNode:
    id: str
    label: str
    ip_address: str
    device_type: str
    layer: int  # 1: Access, 2: Dist, 3: Core, 4: Edge
    status: str
    cpu_utilization: float
    memory_utilization: float
    x: float = 0.0
    y: float = 0.0
    neighbors: List[str] = field(default_factory=list)


@dataclass
class TopologyLink:
    id: str
    source: str
    source_port: str
    target: str
    target_port: str
    speed_bps: int
    status: str
    latency_ms: float
    utilization_pct: float
    link_type: str


class NetworkGraph:
    def __init__(self):
        self.nodes: Dict[str, TopologyNode] = {}
        self.links: Dict[str, TopologyLink] = {}
        self.adj: Dict[str, List[Tuple[str, float, str]]] = {}  # node -> [(neighbor, weight, link_id)]

    def add_node(self, node: TopologyNode) -> None:
        self.nodes[node.id] = node
        if node.id not in self.adj:
            self.adj[node.id] = []

    def add_link(self, link: TopologyLink) -> None:
        self.links[link.id] = link
        weight = max(0.01, link.latency_ms)
        if link.source in self.adj:
            self.adj[link.source].append((link.target, weight, link.id))
        if link.target in self.adj:
            self.adj[link.target].append((link.source, weight, link.id))

    def dijkstra_shortest_path(self, start_node_id: str, target_node_id: str) -> Tuple[List[str], float]:
        """Returns ([node_id_1, node_id_2, ...], total_cost)."""
        if start_node_id not in self.nodes or target_node_id not in self.nodes:
            return [], float("inf")

        distances: Dict[str, float] = {node_id: float("inf") for node_id in self.nodes}
        distances[start_node_id] = 0.0
        previous: Dict[str, Optional[str]] = {node_id: None for node_id in self.nodes}
        pq = [(0.0, start_node_id)]

        while pq:
            curr_dist, curr_node = heapq.heappop(pq)
            if curr_dist > distances[curr_node]:
                continue
            if curr_node == target_node_id:
                break

            for neighbor, weight, _ in self.adj.get(curr_node, []):
                new_dist = curr_dist + weight
                if new_dist < distances[neighbor]:
                    distances[neighbor] = new_dist
                    previous[neighbor] = curr_node
                    heapq.heappush(pq, (new_dist, neighbor))

        # Reconstruct path
        path = []
        curr = target_node_id
        while curr is not None:
            path.append(curr)
            curr = previous[curr]
        path.reverse()

        if path and path[0] == start_node_id:
            return path, distances[target_node_id]
        return [], float("inf")

    def calculate_spanning_tree(self) -> Dict[str, Any]:
        """Calculates Minimum Spanning Tree (MST) using Prim's algorithm."""
        if not self.nodes:
            return {"root": None, "forwarding_links": [], "blocked_links": []}

        # Select Core switch or lowest ID as STP Root
        root_id = min(self.nodes.keys(), key=lambda n: (self.nodes[n].layer != 3, n))
        visited: Set[str] = {root_id}
        forwarding_link_ids: Set[str] = set()

        edges = []
        for nbr, weight, l_id in self.adj.get(root_id, []):
            heapq.heappush(edges, (weight, root_id, nbr, l_id))

        while edges and len(visited) < len(self.nodes):
            weight, u, v, l_id = heapq.heappop(edges)
            if v in visited:
                continue
            visited.add(v)
            forwarding_link_ids.add(l_id)
            for next_nbr, n_weight, n_lid in self.adj.get(v, []):
                if next_nbr not in visited:
                    heapq.heappush(edges, (n_weight, v, next_nbr, n_lid))

        blocked_link_ids = [l_id for l_id in self.links.keys() if l_id not in forwarding_link_ids]

        return {
            "root_id": root_id,
            "forwarding_links": list(forwarding_link_ids),
            "blocked_links": blocked_link_ids,
        }

    def compute_hierarchical_layout(self, width: float = 1200.0, height: float = 800.0) -> None:
        """Computes clean 2D coordinates for UI visualization based on network layer."""
        layers: Dict[int, List[TopologyNode]] = {1: [], 2: [], 3: [], 4: []}
        for n in self.nodes.values():
            layers.setdefault(n.layer, []).append(n)

        layer_y = {4: height * 0.15, 3: height * 0.38, 2: height * 0.62, 1: height * 0.85}

        for l_num, node_list in layers.items():
            count = len(node_list)
            if count == 0:
                continue
            step_x = width / (count + 1)
            for idx, node in enumerate(node_list):
                node.x = round((idx + 1) * step_x, 1)
                node.y = round(layer_y.get(l_num, height * 0.5), 1)


class TopologyEngine:
    def __init__(self):
        pass

    def build_graph(self, devices: List[DeviceModel], links: List[TopologyLinkModel]) -> NetworkGraph:
        graph = NetworkGraph()
        for d in devices:
            node = TopologyNode(
                id=d.id,
                label=d.hostname,
                ip_address=d.ip_address,
                device_type=d.device_type,
                layer=d.layer,
                status=d.status,
                cpu_utilization=d.cpu_utilization,
                memory_utilization=d.memory_utilization,
            )
            graph.add_node(node)

        for l in links:
            link = TopologyLink(
                id=l.id,
                source=l.source_device_id,
                source_port=l.source_interface,
                target=l.target_device_id,
                target_port=l.target_interface,
                speed_bps=l.speed_bps,
                status=l.status,
                latency_ms=l.latency_ms,
                utilization_pct=l.utilization_pct,
                link_type=l.link_type,
            )
            graph.add_link(link)

        graph.compute_hierarchical_layout()
        return graph
