"""
End-to-End (E2E) Pipeline Integration Test
"""

import unittest
import os
import time
from netmonitor.storage.database import DatabaseManager
from netmonitor.storage.repository import StorageRepository
from netmonitor.simulator.simulator_runner import NetworkLabSimulator
from netmonitor.collectors.flow_collector import FlowCollector
from netmonitor.collectors.pcap_collector import PCAPCollector
from netmonitor.collectors.syslog_daemon import SyslogDaemon
from netmonitor.collectors.ping_probe import PingProbe
from netmonitor.api.routes_metrics import MetricsRoutes
from netmonitor.api.routes_topology import TopologyRoutes


class TestE2EPipeline(unittest.TestCase):
    def setUp(self):
        self.db_path = "tests_e2e.db"
        if os.path.exists(self.db_path):
            os.remove(self.db_path)
        self.db = DatabaseManager(self.db_path)
        self.repo = StorageRepository(self.db)

    def tearDown(self):
        if os.path.exists(self.db_path):
            try:
                os.remove(self.db_path)
            except Exception:
                pass

    def test_complete_telemetry_pipeline(self):
        # 1. Initialize Simulator Lab
        sim = NetworkLabSimulator(repo=self.repo)
        sim.initialize_lab()
        devices = self.repo.list_devices()
        self.assertGreaterEqual(len(devices), 14)

        # 2. Ingest Flow Records via Collector
        flow_col = FlowCollector(repo=self.repo)
        raw_flow_batch = sim.flow_gen.generate_flow_batch(count=6)
        flow_col.process_incoming_datagram(raw_flow_batch, ("127.0.0.1", 2055))
        flow_col.collect_cycle()

        flows_in_db = self.repo.query_recent_flows(limit=10)
        self.assertGreaterEqual(len(flows_in_db), 6)

        # 3. Ingest Syslog via SyslogDaemon
        syslog_col = SyslogDaemon(repo=self.repo)
        syslog_col.ingest_message(b"<14>1 2026-08-27T00:00:00Z core-sw01.corp.net OSPF 1 - - OSPF Full Adjacency", sender_ip="10.0.0.1")
        syslogs = self.repo.list_syslog_messages()
        self.assertEqual(len(syslogs), 1)
        self.assertEqual(syslogs[0].hostname, "core-sw01.corp.net")

        # 4. Ingest Packet via PCAPCollector
        pcap_col = PCAPCollector(repo=self.repo)
        # Synthetic DNS query packet
        sample_frame = bytes.fromhex("00112233445566778899aabb08004500003012344000401100000a00000108080808cf700035001c0000123401000001000000000000037777770000010001")
        pcap_col.inject_frame(sample_frame)
        pcap_col.collect_cycle()

        packets = self.repo.list_packets()
        self.assertEqual(len(packets), 1)
        self.assertEqual(packets[0].l7_proto, "DNS")

        # 5. Verify REST API Output
        code_topo, data_topo = TopologyRoutes.handle_get_graph(self.repo)
        self.assertEqual(code_topo, 200)
        self.assertGreater(len(data_topo["data"]["nodes"]), 10)
        self.assertGreater(len(data_topo["data"]["links"]), 10)

        code_metrics, data_metrics = MetricsRoutes.handle_metrics_summary(self.repo)
        self.assertEqual(code_metrics, 200)
        self.assertGreater(data_metrics["data"]["total_devices"], 10)


if __name__ == "__main__":
    unittest.main()
