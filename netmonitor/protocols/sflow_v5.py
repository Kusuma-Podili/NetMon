"""
sFlow Version 5 Protocol Decoder
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Implements InMon sFlow v5 datagram parsing specification.
Handles Flow Samples (Format 1) and Counter Samples (Format 2) with XDR decoding.
"""

from __future__ import annotations
import struct
import socket
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, field

SFLOW_VERSION_5 = 5

# Sample Types
SFLOW_FLOW_SAMPLE = 1
SFLOW_COUNTER_SAMPLE = 2
SFLOW_EXPANDED_FLOW_SAMPLE = 3
SFLOW_EXPANDED_COUNTER_SAMPLE = 4

# Flow Record Formats (Enterprise 0)
RECORD_RAW_PACKET_HEADER = 1
RECORD_ETHERNET_FRAME_DATA = 2
RECORD_IPV4_DATA = 3
RECORD_IPV6_DATA = 4
RECORD_EXTENDED_SWITCH_DATA = 1001
RECORD_EXTENDED_ROUTER_DATA = 1002

# Counter Record Formats
RECORD_GENERIC_INTERFACE_COUNTERS = 1
RECORD_ETHERNET_INTERFACE_COUNTERS = 2
RECORD_PROCESSOR_COUNTERS = 1001


@dataclass
class sFlowFlowRecord:
    src_ip: str = "0.0.0.0"
    dst_ip: str = "0.0.0.0"
    src_port: int = 0
    dst_port: int = 0
    protocol: int = 6
    protocol_name: str = "TCP"
    bytes: int = 0
    packets: int = 1
    tcp_flags: int = 0
    tos: int = 0
    input_if: int = 0
    output_if: int = 0
    src_vlan: int = 0
    dst_vlan: int = 0
    frame_length: int = 0
    sampled_packet_size: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "protocol_name": self.protocol_name,
            "bytes": self.bytes,
            "packets": self.packets,
            "tcp_flags": self.tcp_flags,
            "tos": self.tos,
            "input_if": self.input_if,
            "output_if": self.output_if,
            "src_vlan": self.src_vlan,
            "dst_vlan": self.dst_vlan,
            "frame_length": self.frame_length,
        }


@dataclass
class sFlowInterfaceCounters:
    if_index: int
    if_type: int
    if_speed: int
    if_direction: int
    if_admin_status: int
    if_oper_status: int
    in_octets: int
    in_ucast_pkts: int
    in_multicast_pkts: int
    in_broadcast_pkts: int
    in_discards: int
    in_errors: int
    out_octets: int
    out_ucast_pkts: int
    out_multicast_pkts: int
    out_broadcast_pkts: int
    out_discards: int
    out_errors: int


@dataclass
class sFlowDatagram:
    version: int
    agent_ip: str
    sub_agent_id: int
    sequence_number: int
    uptime_ms: int
    samples_count: int
    flow_records: List[sFlowFlowRecord]
    counter_records: List[sFlowInterfaceCounters]

    @classmethod
    def decode(cls, data: bytes) -> sFlowDatagram:
        if len(data) < 28:
            raise ValueError(f"sFlow datagram too short: {len(data)} bytes")

        offset = 0
        version, agent_ip_type = struct.unpack(">II", data[offset : offset + 8])
        offset += 8

        if version != SFLOW_VERSION_5:
            raise ValueError(f"Expected sFlow v5, got {version}")

        # IP address decoding (1=IPv4, 2=IPv6)
        if agent_ip_type == 1:
            agent_ip = socket.inet_ntoa(data[offset : offset + 4])
            offset += 4
        else:
            agent_ip = socket.inet_ntop(socket.AF_INET6, data[offset : offset + 16])
            offset += 16

        sub_agent_id, seq_num, uptime_ms, num_samples = struct.unpack(">IIII", data[offset : offset + 16])
        offset += 16

        flow_records: List[sFlowFlowRecord] = []
        counter_records: List[sFlowInterfaceCounters] = []

        for _ in range(num_samples):
            if offset + 8 > len(data):
                break
            sample_tag, sample_length = struct.unpack(">II", data[offset : offset + 8])
            offset += 8
            sample_end = offset + sample_length
            sample_data = data[offset:sample_end]
            offset = sample_end

            sample_enterprise = sample_tag >> 12
            sample_format = sample_tag & 0xFFF

            if sample_format in (SFLOW_FLOW_SAMPLE, SFLOW_EXPANDED_FLOW_SAMPLE):
                # Flow Sample
                if len(sample_data) < 20:
                    continue
                s_seq, s_source, s_rate, s_pool, s_drops, s_input, s_output, num_elements = struct.unpack(
                    ">IIIIIIII", sample_data[:32]
                ) if len(sample_data) >= 32 else (0, 0, 1, 0, 0, 0, 0, 0)
                elem_offset = 32

                rec = sFlowFlowRecord(input_if=s_input, output_if=s_output)

                for _ in range(num_elements):
                    if elem_offset + 8 > len(sample_data):
                        break
                    elem_tag, elem_len = struct.unpack(">II", sample_data[elem_offset : elem_offset + 8])
                    elem_offset += 8
                    elem_end = elem_offset + elem_len
                    elem_data = sample_data[elem_offset:elem_end]
                    elem_offset = ((elem_end + 3) // 4) * 4  # 4-byte XDR alignment

                    elem_format = elem_tag & 0xFFF
                    if elem_format == RECORD_RAW_PACKET_HEADER and len(elem_data) >= 16:
                        proto_hdr, frame_len, stripped, hdr_len = struct.unpack(">IIII", elem_data[:16])
                        rec.frame_length = frame_len
                        rec.bytes = frame_len * s_rate
                        # Parse simple IPv4 packet header if protocol is Ethernet
                        raw_hdr = elem_data[16 : 16 + hdr_len]
                        if len(raw_hdr) >= 34:  # 14 Ethernet + 20 IP
                            eth_type = struct.unpack(">H", raw_hdr[12:14])[0]
                            if eth_type == 0x0800:  # IPv4
                                ip_hdr = raw_hdr[14:]
                                proto = ip_hdr[9]
                                rec.protocol = proto
                                rec.protocol_name = "TCP" if proto == 6 else ("UDP" if proto == 17 else f"PROTO-{proto}")
                                rec.src_ip = socket.inet_ntoa(ip_hdr[12:16])
                                rec.dst_ip = socket.inet_ntoa(ip_hdr[16:20])
                                if proto in (6, 17) and len(ip_hdr) >= 24:
                                    rec.src_port, rec.dst_port = struct.unpack(">HH", ip_hdr[20:24])

                    elif elem_format == RECORD_IPV4_DATA and len(elem_data) >= 28:
                        (
                            len_octets,
                            proto,
                            raw_src,
                            raw_dst,
                            src_p,
                            dst_p,
                            tcp_f,
                            tos,
                        ) = struct.unpack(">II4s4sIIII", elem_data[:28])
                        rec.bytes = len_octets * s_rate
                        rec.protocol = proto
                        rec.src_ip = socket.inet_ntoa(raw_src)
                        rec.dst_ip = socket.inet_ntoa(raw_dst)
                        rec.src_port = src_p
                        rec.dst_port = dst_p
                        rec.tcp_flags = tcp_f
                        rec.tos = tos

                flow_records.append(rec)

            elif sample_format in (SFLOW_COUNTER_SAMPLE, SFLOW_EXPANDED_COUNTER_SAMPLE):
                # Counter Sample
                if len(sample_data) >= 20:
                    c_seq, c_source, num_elem = struct.unpack(">III", sample_data[:12])
                    c_offset = 12
                    for _ in range(num_elem):
                        if c_offset + 8 > len(sample_data):
                            break
                        c_tag, c_len = struct.unpack(">II", sample_data[c_offset : c_offset + 8])
                        c_offset += 8
                        c_end = c_offset + c_len
                        c_data = sample_data[c_offset:c_end]
                        c_offset = ((c_end + 3) // 4) * 4

                        c_format = c_tag & 0xFFF
                        if c_format == RECORD_GENERIC_INTERFACE_COUNTERS and len(c_data) >= 88:
                            fields = struct.unpack(">IIQIIIIIIQIIIIII", c_data[:88])
                            counter_records.append(
                                sFlowInterfaceCounters(
                                    if_index=fields[0],
                                    if_type=fields[1],
                                    if_speed=fields[2],
                                    if_direction=fields[3],
                                    if_admin_status=fields[4],
                                    if_oper_status=fields[5],
                                    in_octets=fields[6],
                                    in_ucast_pkts=fields[7],
                                    in_multicast_pkts=fields[8],
                                    in_broadcast_pkts=fields[9],
                                    in_discards=fields[10],
                                    in_errors=fields[11],
                                    out_octets=fields[12],
                                    out_ucast_pkts=fields[13],
                                    out_multicast_pkts=fields[14],
                                    out_broadcast_pkts=fields[15],
                                    out_discards=fields[16],
                                    out_errors=fields[17],
                                )
                            )

        return cls(
            version=version,
            agent_ip=agent_ip,
            sub_agent_id=sub_agent_id,
            sequence_number=seq_num,
            uptime_ms=uptime_ms,
            samples_count=num_samples,
            flow_records=flow_records,
            counter_records=counter_records,
        )
