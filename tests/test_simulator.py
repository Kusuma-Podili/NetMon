"""
Unit Tests: Virtual Network Simulator & Traffic Generator
"""

import unittest
from netmonitor.storage.database import DatabaseManager
from netmonitor.storage.repository import StorageRepository
from netmonitor.simulator.topology_generator import EnterpriseTopologyGenerator
from netmonitor.simulator.virtual_device import VirtualDevice
from netmonitor.simulator.virtual_flow_generator import VirtualFlowGenerator
from netmonitor.protocols.netflow_v5 import NetFlowV5Packet


class TestSimulator(unittest.TestCase):
    def test_topology_generator(self):
        devices, ifaces, links = EnterpriseTopologyGenerator.generate_devices_and_links()
        self.assertGreaterEqual(len(devices), 14)
        self.assertGreater(len(ifaces), 50)
        self.assertGreater(len(links), 10)

        # Check core switches exist
        core_switches = [d for d in devices if d.device_type == "core_switch"]
        self.assertEqual(len(core_switches), 2)

    def test_virtual_device_step(self):
        devices, ifaces, _ = EnterpriseTopologyGenerator.generate_devices_and_links()
        dev = devices[0]
        dev_ifaces = [i for i in ifaces if i.device_id == dev.id]

        vdev = VirtualDevice(dev, dev_ifaces)
        initial_octets = dev_ifaces[0].in_octets
        vdev.step(delta_seconds=2.0)

        self.assertGreater(dev_ifaces[0].in_octets, initial_octets)
        self.assertGreater(dev.cpu_utilization, 0.0)

    def test_flow_generator_batch(self):
        gen = VirtualFlowGenerator()
        packet_bytes = gen.generate_flow_batch(count=5)
        self.assertGreater(len(packet_bytes), 24)

        decoded = NetFlowV5Packet.decode(packet_bytes)
        self.assertEqual(len(decoded.records), 5)
        self.assertEqual(decoded.version, 5)


if __name__ == "__main__":
    unittest.main()
