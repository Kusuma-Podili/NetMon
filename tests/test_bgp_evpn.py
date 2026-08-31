"""
Unit Tests: BGP EVPN Datacenter Fabric Dissector
"""

import unittest
import struct
import socket
from netmonitor.protocols.dissectors.bgp_evpn_fabric import BGPEVPNFabricAnalyzer


class TestBGPEVPN(unittest.TestCase):
    def test_evpn_route_type_2_mac_ip_advertisement(self):
        # Build Type 2 NLRI (37 bytes):
        # RouteType (1B) = 2, Length (1B) = 35
        # RD (8B) = Type 0 (ASN 65001 : ID 100)
        # ESI (10B) = 0
        # EthTag (4B) = 0
        # MacLen (1B) = 48, MAC (6B) = 00:11:22:33:44:55
        # IPLen (1B) = 32, IP (4B) = 10.100.1.50
        # MPLS/VNI Label (3B) = 50000 << 4 = 800000
        
        rd = struct.pack(">HHI", 0, 65001, 100)
        esi = b"\x00" * 10
        eth_tag = struct.pack(">I", 0)
        mac = b"\x30\x00\x11\x22\x33\x44\x55"  # mac_len=48 + mac
        ip = b"\x20" + socket.inet_aton("10.100.1.50")  # ip_len=32 + ip
        vni_bytes = (50000 << 4).to_bytes(3, "big")

        raw_nlri = bytes([2, len(rd + esi + eth_tag + mac + ip + vni_bytes)]) + rd + esi + eth_tag + mac + ip + vni_bytes
        route = BGPEVPNFabricAnalyzer.parse_evpn_nlri(raw_nlri)

        self.assertIsNotNone(route)
        self.assertEqual(route.route_type, 2)
        self.assertEqual(route.route_distinguisher, "65001:100")
        self.assertEqual(route.mac_address, "00:11:22:33:44:55")
        self.assertEqual(route.ip_address, "10.100.1.50")
        self.assertEqual(route.vni, 50000)

    def test_evpn_route_type_5_ip_prefix(self):
        rd = struct.pack(">HHI", 0, 65002, 200)
        esi = b"\x00" * 10
        eth_tag = struct.pack(">I", 0)
        ip_pfx = b"\x18" + socket.inet_aton("192.168.10.0")  # /24 prefix
        vni_bytes = (10001 << 4).to_bytes(3, "big")

        raw_nlri = bytes([5, len(rd + esi + eth_tag + ip_pfx + vni_bytes)]) + rd + esi + eth_tag + ip_pfx + vni_bytes
        route = BGPEVPNFabricAnalyzer.parse_evpn_nlri(raw_nlri)

        self.assertIsNotNone(route)
        self.assertEqual(route.route_type, 5)
        self.assertEqual(route.route_distinguisher, "65002:200")
        self.assertEqual(route.ip_address, "192.168.10.0")
        self.assertEqual(route.ip_prefix_len, 24)
        self.assertEqual(route.vni, 10001)


if __name__ == "__main__":
    unittest.main()
