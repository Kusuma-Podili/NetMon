"""
Unit Tests: Flow Parsers (NetFlow v5/v9, sFlow v5, IPFIX)
"""

import unittest
import struct
import socket
from netmonitor.protocols.netflow_v5 import NetFlowV5Packet, NetFlowV5Record
from netmonitor.protocols.netflow_v9 import NetFlowV9Packet, FlowTemplate, TemplateField, FIELD_IPV4_SRC_ADDR, FIELD_IPV4_DST_ADDR, FIELD_IN_BYTES, FIELD_IN_PKTS, FIELD_PROTOCOL
from netmonitor.protocols.sflow_v5 import sFlowDatagram, SFLOW_VERSION_5
from netmonitor.protocols.ipfix import IPFIXMessage, IPFIXTemplate, IPFIXInformationElement, IE_SOURCE_IPV4_ADDRESS, IE_DESTINATION_IPV4_ADDRESS, IE_OCTET_DELTA_COUNT


class TestFlowParsers(unittest.TestCase):
    def test_netflow_v5_encode_decode(self):
        records = [
            NetFlowV5Record(
                src_ip="192.168.1.50",
                dst_ip="10.0.0.1",
                nexthop_ip="10.0.0.254",
                input_if=1,
                output_if=2,
                packets=15,
                bytes=15000,
                first_uptime_ms=1000,
                last_uptime_ms=2500,
                src_port=54321,
                dst_port=443,
                tcp_flags=24,
                protocol=6,
                protocol_name="TCP",
                tos=0,
                src_as=65001,
                dst_as=65002,
                src_mask=24,
                dst_mask=24,
            )
        ]
        pkt = NetFlowV5Packet(
            version=5,
            count=1,
            sys_uptime_ms=5000,
            unix_secs=1700000000,
            unix_nsecs=0,
            flow_sequence=1,
            engine_type=0,
            engine_id=0,
            sampling_interval=1,
            records=records,
        )
        encoded = pkt.encode()
        self.assertEqual(len(encoded), 24 + 48)

        decoded = NetFlowV5Packet.decode(encoded)
        self.assertEqual(decoded.version, 5)
        self.assertEqual(decoded.count, 1)
        self.assertEqual(len(decoded.records), 1)
        r = decoded.records[0]
        self.assertEqual(r.src_ip, "192.168.1.50")
        self.assertEqual(r.dst_ip, "10.0.0.1")
        self.assertEqual(r.src_port, 54321)
        self.assertEqual(r.dst_port, 443)
        self.assertEqual(r.bytes, 15000)
        self.assertEqual(r.packets, 15)

    def test_netflow_v9_template_and_data_flowset(self):
        # 1. Build Header: >HHIIII (20 bytes)
        hdr = struct.pack(">HHIIII", 9, 2, 10000, 1700000000, 1, 100)

        # 2. Template FlowSet (ID=0, Length=20)
        # Template ID 256 with 3 fields: src_ip (4), dst_ip (4), in_bytes (4)
        tmpl_data = struct.pack(">HH", 256, 3)
        tmpl_data += struct.pack(">HH", FIELD_IPV4_SRC_ADDR, 4)
        tmpl_data += struct.pack(">HH", FIELD_IPV4_DST_ADDR, 4)
        tmpl_data += struct.pack(">HH", FIELD_IN_BYTES, 4)
        tmpl_flowset = struct.pack(">HH", 0, 4 + len(tmpl_data)) + tmpl_data

        # 3. Data FlowSet (ID=256, Length=16)
        data_records = socket.inet_aton("10.1.1.1") + socket.inet_aton("10.2.2.2") + struct.pack(">I", 85000)
        data_flowset = struct.pack(">HH", 256, 4 + len(data_records)) + data_records

        packet_bytes = hdr + tmpl_flowset + data_flowset
        decoded = NetFlowV9Packet.decode(packet_bytes)

        self.assertEqual(decoded.version, 9)
        self.assertEqual(decoded.templates_parsed, 1)
        self.assertEqual(len(decoded.records), 1)
        self.assertEqual(decoded.records[0].src_ip, "10.1.1.1")
        self.assertEqual(decoded.records[0].dst_ip, "10.2.2.2")
        self.assertEqual(decoded.records[0].bytes, 85000)


if __name__ == "__main__":
    unittest.main()
