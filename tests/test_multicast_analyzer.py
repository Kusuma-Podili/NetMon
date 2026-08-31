"""
Unit Tests: Multicast Analyzer & IGMP Group Tracker
"""

import unittest
import struct
import socket
from netmonitor.protocols.dissectors.multicast_analyzer import MulticastAnalyzer


class TestMulticastAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = MulticastAnalyzer()

    def test_igmp_v2_join_and_leave(self):
        # IGMPv2 Report for 239.255.255.250 (SSDP)
        join_payload = struct.pack(">BBH4s", 0x16, 0, 0, socket.inet_aton("239.255.255.250"))
        res_join = self.analyzer.dissect_igmp(join_payload, "192.168.1.100")
        self.assertTrue(res_join["valid"])
        self.assertEqual(res_join["type"], "IGMP_V2_MEMBERSHIP_REPORT")
        self.assertIn("192.168.1.100", self.analyzer.get_active_groups().get("239.255.255.250", []))

        # IGMPv2 Leave for 239.255.255.250
        leave_payload = struct.pack(">BBH4s", 0x17, 0, 0, socket.inet_aton("239.255.255.250"))
        res_leave = self.analyzer.dissect_igmp(leave_payload, "192.168.1.100")
        self.assertTrue(res_leave["valid"])
        self.assertEqual(res_leave["type"], "IGMP_V2_LEAVE_GROUP")
        self.assertNotIn("192.168.1.100", self.analyzer.get_active_groups().get("239.255.255.250", []))

    def test_igmp_v3_membership_report(self):
        # IGMPv3 Report (8 bytes header: Type, Resv, Checksum, Resv, NumRecords)
        hdr = struct.pack(">BBHHH", 0x22, 0, 0, 0, 1)
        rec = struct.pack(">BBH4s", 2, 0, 0, socket.inet_aton("224.0.1.1"))  # EXCLUDE mode, 0 sources
        payload = hdr + rec

        res = self.analyzer.dissect_igmp(payload, "10.0.0.15")
        self.assertTrue(res["valid"])
        self.assertEqual(res["type"], "IGMP_V3_MEMBERSHIP_REPORT")
        self.assertEqual(len(res["records"]), 1)
        self.assertEqual(res["records"][0]["group_address"], "224.0.1.1")


if __name__ == "__main__":
    unittest.main()
