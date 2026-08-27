"""
Integration Tests: REST API Gateway Route Handlers
"""

import unittest
import os
from netmonitor.storage.database import DatabaseManager
from netmonitor.storage.repository import StorageRepository
from netmonitor.storage.models import DeviceModel, AlertModel
from netmonitor.api.routes_devices import DeviceRoutes
from netmonitor.api.routes_metrics import MetricsRoutes
from netmonitor.api.routes_topology import TopologyRoutes
from netmonitor.api.routes_alerts import AlertRoutes
from netmonitor.api.routes_ipam import IPAMRoutes
from netmonitor.api.routes_system import SystemRoutes


class TestAPIEndpoints(unittest.TestCase):
    def setUp(self):
        self.db_path = "tests_api.db"
        if os.path.exists(self.db_path):
            os.remove(self.db_path)
        self.db = DatabaseManager(self.db_path)
        self.repo = StorageRepository(self.db)

        # Seed sample device
        self.dev = DeviceModel(
            id="dev-test-01",
            hostname="test-sw01.corp.net",
            ip_address="10.0.0.10",
            device_type="core_switch",
            status="UP",
            cpu_utilization=35.0,
            memory_utilization=50.0,
            layer=3,
        )
        self.repo.add_device(self.dev)

    def tearDown(self):
        if os.path.exists(self.db_path):
            try:
                os.remove(self.db_path)
            except Exception:
                pass

    def test_get_system_health(self):
        code, data = SystemRoutes.handle_health()
        self.assertEqual(code, 200)
        self.assertEqual(data["status"], "healthy")

    def test_list_and_get_devices(self):
        code, data = DeviceRoutes.handle_list_devices(self.repo, {})
        self.assertEqual(code, 200)
        self.assertEqual(data["total"], 1)

        code_get, data_get = DeviceRoutes.handle_get_device(self.repo, "dev-test-01")
        self.assertEqual(code_get, 200)
        self.assertEqual(data_get["data"]["hostname"], "test-sw01.corp.net")

    def test_create_and_delete_device(self):
        new_payload = {
            "hostname": "new-rtr.corp.net",
            "ip_address": "10.0.0.99",
            "device_type": "router",
            "layer": 4,
        }
        code, data = DeviceRoutes.handle_create_device(self.repo, new_payload)
        self.assertEqual(code, 201)
        new_id = data["device_id"]

        del_code, del_data = DeviceRoutes.handle_delete_device(self.repo, new_id)
        self.assertEqual(del_code, 200)

    def test_metrics_summary(self):
        code, data = MetricsRoutes.handle_metrics_summary(self.repo)
        self.assertEqual(code, 200)
        self.assertEqual(data["data"]["total_devices"], 1)
        self.assertEqual(data["data"]["devices_up"], 1)

    def test_topology_graph(self):
        code, data = TopologyRoutes.handle_get_graph(self.repo)
        self.assertEqual(code, 200)
        self.assertEqual(len(data["data"]["nodes"]), 1)

    def test_ipam_calculate_api(self):
        code, data = IPAMRoutes.handle_calculate_subnet({"cidr": "172.16.0.0/22"})
        self.assertEqual(code, 200)
        self.assertEqual(data["data"]["total_hosts"], 1024)


if __name__ == "__main__":
    unittest.main()
