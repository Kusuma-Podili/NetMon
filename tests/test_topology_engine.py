"""
Unit Tests: Topology Engine Graph Algorithms
"""

import unittest
from netmonitor.engine.topology_engine import NetworkGraph, TopologyNode, TopologyLink


class TestTopologyEngine(unittest.TestCase):
    def setUp(self):
        self.graph = NetworkGraph()
        # Create a 4-node diamond network
        # (CoreA) ---- (DistA) ---- (AccessA)
        #   |            |
        # (CoreB) ---- (DistB)
        self.graph.add_node(TopologyNode("core-01", "Core Switch 1", "10.0.0.1", "core_switch", layer=3, status="UP", cpu_utilization=20.0, memory_utilization=40.0))
        self.graph.add_node(TopologyNode("core-02", "Core Switch 2", "10.0.0.2", "core_switch", layer=3, status="UP", cpu_utilization=15.0, memory_utilization=35.0))
        self.graph.add_node(TopologyNode("dist-01", "Dist Switch 1", "10.1.0.1", "dist_switch", layer=2, status="UP", cpu_utilization=10.0, memory_utilization=30.0))
        self.graph.add_node(TopologyNode("access-01", "Access Switch 1", "10.2.0.1", "access_switch", layer=1, status="UP", cpu_utilization=5.0, memory_utilization=25.0))

        self.graph.add_link(TopologyLink("l1", "core-01", "Gi0/1", "dist-01", "Gi0/1", 10000000000, "UP", latency_ms=0.5, utilization_pct=10.0, link_type="fiber"))
        self.graph.add_link(TopologyLink("l2", "core-01", "Gi0/2", "core-02", "Gi0/2", 100000000000, "UP", latency_ms=0.1, utilization_pct=5.0, link_type="fiber"))
        self.graph.add_link(TopologyLink("l3", "dist-01", "Gi0/2", "access-01", "Gi0/1", 1000000000, "UP", latency_ms=0.8, utilization_pct=2.0, link_type="ethernet"))

    def test_dijkstra_shortest_path(self):
        path, cost = self.graph.dijkstra_shortest_path("core-01", "access-01")
        self.assertEqual(path, ["core-01", "dist-01", "access-01"])
        self.assertAlmostEqual(cost, 1.3, places=2)

    def test_dijkstra_unreachable_node(self):
        self.graph.add_node(TopologyNode("isolated-01", "Isolated", "10.99.0.1", "server", layer=1, status="DOWN", cpu_utilization=0, memory_utilization=0))
        path, cost = self.graph.dijkstra_shortest_path("core-01", "isolated-01")
        self.assertEqual(path, [])
        self.assertEqual(cost, float("inf"))

    def test_spanning_tree_calculation(self):
        stp = self.graph.calculate_spanning_tree()
        self.assertIsNotNone(stp["root_id"])
        self.assertEqual(len(stp["forwarding_links"]), 3)
        self.assertEqual(len(stp["blocked_links"]), 0)


if __name__ == "__main__":
    unittest.main()
