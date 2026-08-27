"""
Unit Tests: IPAM CIDR Subnet Calculator and Overlap Detection
"""

import unittest
from netmonitor.engine.ipam_engine import SubnetCalculator, IPAMEngine


class TestIPAM(unittest.TestCase):
    def test_subnet_calculation_slash_24(self):
        calc = SubnetCalculator.calculate_ipv4("192.168.1.15/24")
        self.assertEqual(calc.network_address, "192.168.1.0")
        self.assertEqual(calc.broadcast_address, "192.168.1.255")
        self.assertEqual(calc.netmask, "255.255.255.0")
        self.assertEqual(calc.first_usable_ip, "192.168.1.1")
        self.assertEqual(calc.last_usable_ip, "192.168.1.254")
        self.assertEqual(calc.total_hosts, 256)
        self.assertEqual(calc.usable_hosts, 254)

    def test_subnet_calculation_point_to_point_slash_30(self):
        calc = SubnetCalculator.calculate_ipv4("10.0.0.5/30")
        self.assertEqual(calc.network_address, "10.0.0.4")
        self.assertEqual(calc.broadcast_address, "10.0.0.7")
        self.assertEqual(calc.total_hosts, 4)
        self.assertEqual(calc.usable_hosts, 2)
        self.assertEqual(calc.first_usable_ip, "10.0.0.5")
        self.assertEqual(calc.last_usable_ip, "10.0.0.6")

    def test_ip_overlap_detection(self):
        # Overlapping: 10.0.0.0/16 and 10.0.1.0/24
        self.assertTrue(IPAMEngine.check_overlap("10.0.0.0/16", "10.0.1.0/24"))
        # Non-overlapping: 10.0.0.0/24 and 10.0.1.0/24
        self.assertFalse(IPAMEngine.check_overlap("10.0.0.0/24", "10.0.1.0/24"))

    def test_subdivide_subnet(self):
        subnets = IPAMEngine.subdivide_subnet("10.0.0.0/24", new_prefix=26)
        self.assertEqual(len(subnets), 4)
        self.assertEqual(subnets[0], "10.0.0.0/26")
        self.assertEqual(subnets[1], "10.0.0.64/26")
        self.assertEqual(subnets[2], "10.0.0.128/26")
        self.assertEqual(subnets[3], "10.0.0.192/26")


if __name__ == "__main__":
    unittest.main()
