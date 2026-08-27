"""
Unit Tests: Deep Packet Inspection (DPI) Protocol Dissector
"""

import unittest
import struct
import socket
from netmonitor.protocols.dpi import DeepPacketInspector


class TestDPI(unittest.TestCase):
    def test_dissect_ipv4_tcp_frame(self):
        # 1. Ethernet Header (14 bytes): Dst MAC, Src MAC, EtherType=0x0800 (IPv4)
        eth_hdr = bytes.fromhex("00112233445566778899aabb0800")

        # 2. IPv4 Header (20 bytes): Version=4, IHL=5, Proto=6 (TCP), Src=10.0.0.1, Dst=10.0.0.2
        ip_hdr = struct.pack(
            ">BBHHHBBH4s4s",
            0x45, 0x00, 40, 0x1234, 0x4000, 64, 6, 0x0000,
            socket.inet_aton("10.0.0.1"), socket.inet_aton("10.0.0.2")
        )

        # 3. TCP Header (20 bytes): SrcPort=54321, DstPort=80, Seq=100, Ack=200, Flags=SYN+ACK
        tcp_hdr = struct.pack(">HHIIHHHH", 54321, 80, 100, 200, (5 << 12) | 0x12, 65535, 0, 0)

        raw_frame = eth_hdr + ip_hdr + tcp_hdr
        packet = DeepPacketInspector.dissect(raw_frame)

        self.assertIsNotNone(packet.l2)
        self.assertEqual(packet.l2.ethertype_name, "IPv4")
        self.assertIsNotNone(packet.l3)
        self.assertEqual(packet.l3.src_ip, "10.0.0.1")
        self.assertEqual(packet.l3.dst_ip, "10.0.0.2")
        self.assertEqual(packet.l3.protocol_name, "TCP")
        self.assertIsNotNone(packet.l4)
        self.assertEqual(packet.l4.src_port, 54321)
        self.assertEqual(packet.l4.dst_port, 80)
        self.assertTrue(packet.l4.tcp_flags["SYN"])
        self.assertTrue(packet.l4.tcp_flags["ACK"])

    def test_dissect_vlan_tagged_udp_frame(self):
        # 1. 802.1Q VLAN Tagged Ethernet (18 bytes): EtherType=0x8100, VLAN ID=100, Next=0x0800
        eth_vlan_hdr = bytes.fromhex("00112233445566778899aabb810000640800")

        # 2. IPv4 Header: Proto=17 (UDP)
        ip_hdr = struct.pack(
            ">BBHHHBBH4s4s",
            0x45, 0x00, 36, 0x5678, 0x4000, 64, 17, 0x0000,
            socket.inet_aton("192.168.1.10"), socket.inet_aton("8.8.8.8")
        )

        dns_payload = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\x03www\x06google\x03com\x00\x00\x01\x00\x01"
        # 3. UDP Header (8 bytes): SrcPort=53000, DstPort=53 (DNS)
        udp_hdr = struct.pack(">HHHH", 53000, 53, 8 + len(dns_payload), 0)

        raw_frame = eth_vlan_hdr + ip_hdr + udp_hdr + dns_payload
        packet = DeepPacketInspector.dissect(raw_frame)

        self.assertIsNotNone(packet.l2)
        self.assertEqual(packet.l2.vlan_id, 100)
        self.assertIsNotNone(packet.l3)
        self.assertEqual(packet.l3.protocol_name, "UDP")
        self.assertIsNotNone(packet.l7)
        self.assertEqual(packet.l7.protocol, "DNS")
        self.assertIn("www.google.com", packet.l7.summary)


if __name__ == "__main__":
    unittest.main()
