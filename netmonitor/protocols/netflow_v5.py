"""
NetFlow Version 5 Protocol Decoder
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Implements Cisco NetFlow v5 binary format specification.
Each packet contains a 24-byte Header followed by up to thirty 48-byte Flow Records.
"""

from __future__ import annotations
import struct
import socket
from typing import List, Dict, Any, Tuple
from dataclasses import dataclass

PROTOCOL_MAP = {
    1: "ICMP",
    2: "IGMP",
    6: "TCP",
    17: "UDP",
    41: "IPv6-Encapsulation",
    47: "GRE",
    50: "ESP",
    51: "AH",
    58: "ICMPv6",
    89: "OSPF",
    103: "PIM",
    112: "VRRP",
    132: "SCTP",
}


@dataclass
class NetFlowV5Record:
    src_ip: str
    dst_ip: str
    nexthop_ip: str
    input_if: int
    output_if: int
    packets: int
    bytes: int
    first_uptime_ms: int
    last_uptime_ms: int
    src_port: int
    dst_port: int
    tcp_flags: int
    protocol: int
    protocol_name: str
    tos: int
    src_as: int
    dst_as: int
    src_mask: int
    dst_mask: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "nexthop_ip": self.nexthop_ip,
            "input_if": self.input_if,
            "output_if": self.output_if,
            "packets": self.packets,
            "bytes": self.bytes,
            "first_uptime_ms": self.first_uptime_ms,
            "last_uptime_ms": self.last_uptime_ms,
            "duration_ms": max(0, self.last_uptime_ms - self.first_uptime_ms),
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "tcp_flags": self.tcp_flags,
            "protocol": self.protocol,
            "protocol_name": self.protocol_name,
            "tos": self.tos,
            "src_as": self.src_as,
            "dst_as": self.dst_as,
            "src_mask": self.src_mask,
            "dst_mask": self.dst_mask,
        }


@dataclass
class NetFlowV5Packet:
    version: int
    count: int
    sys_uptime_ms: int
    unix_secs: int
    unix_nsecs: int
    flow_sequence: int
    engine_type: int
    engine_id: int
    sampling_interval: int
    records: List[NetFlowV5Record]

    @classmethod
    def decode(cls, data: bytes) -> NetFlowV5Packet:
        if len(data) < 24:
            raise ValueError(f"NetFlow v5 packet too short: {len(data)} bytes (minimum 24)")

        # Unpack 24-byte header: >HHIIIIBBH
        (
            version,
            count,
            sys_uptime_ms,
            unix_secs,
            unix_nsecs,
            flow_sequence,
            engine_type,
            engine_id,
            sampling_interval,
        ) = struct.unpack(">HHIIIIBBH", data[:24])

        if version != 5:
            raise ValueError(f"Expected NetFlow v5, got version {version}")

        records: List[NetFlowV5Record] = []
        offset = 24
        for _ in range(count):
            if offset + 48 > len(data):
                break
            record_bytes = data[offset : offset + 48]
            offset += 48

            # Unpack 48-byte record: >IIIHHIIIIHHBBBBHHBBH
            # struct format: >4s4s4sHHIIIIHHBBBBHHBBH
            (
                raw_src_ip,
                raw_dst_ip,
                raw_nexthop,
                input_if,
                output_if,
                d_pkts,
                d_octets,
                first_ms,
                last_ms,
                src_port,
                dst_port,
                _pad1,
                tcp_flags,
                proto,
                tos,
                src_as,
                dst_as,
                src_mask,
                dst_mask,
                _pad2,
            ) = struct.unpack(">4s4s4sHHIIIIHHBBBBHHBBH", record_bytes)

            src_ip = socket.inet_ntoa(raw_src_ip)
            dst_ip = socket.inet_ntoa(raw_dst_ip)
            nexthop = socket.inet_ntoa(raw_nexthop)
            proto_name = PROTOCOL_MAP.get(proto, f"PROTO-{proto}")

            records.append(
                NetFlowV5Record(
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    nexthop_ip=nexthop,
                    input_if=input_if,
                    output_if=output_if,
                    packets=d_pkts,
                    bytes=d_octets,
                    first_uptime_ms=first_ms,
                    last_uptime_ms=last_ms,
                    src_port=src_port,
                    dst_port=dst_port,
                    tcp_flags=tcp_flags,
                    protocol=proto,
                    protocol_name=proto_name,
                    tos=tos,
                    src_as=src_as,
                    dst_as=dst_as,
                    src_mask=src_mask,
                    dst_mask=dst_mask,
                )
            )

        return cls(
            version=version,
            count=count,
            sys_uptime_ms=sys_uptime_ms,
            unix_secs=unix_secs,
            unix_nsecs=unix_nsecs,
            flow_sequence=flow_sequence,
            engine_type=engine_type,
            engine_id=engine_id,
            sampling_interval=sampling_interval,
            records=records,
        )

    def encode(self) -> bytes:
        """Serializes back to binary NetFlow v5 format."""
        header = struct.pack(
            ">HHIIIIBBH",
            5,
            len(self.records),
            self.sys_uptime_ms,
            self.unix_secs,
            self.unix_nsecs,
            self.flow_sequence,
            self.engine_type,
            self.engine_id,
            self.sampling_interval,
        )
        record_bytes = bytearray()
        for r in self.records:
            record_bytes.extend(
                struct.pack(
                    ">4s4s4sHHIIIIHHBBBBHHBBH",
                    socket.inet_aton(r.src_ip),
                    socket.inet_aton(r.dst_ip),
                    socket.inet_aton(r.nexthop_ip),
                    r.input_if,
                    r.output_if,
                    r.packets,
                    r.bytes,
                    r.first_uptime_ms,
                    r.last_uptime_ms,
                    r.src_port,
                    r.dst_port,
                    0,
                    r.tcp_flags,
                    r.protocol,
                    r.tos,
                    r.src_as,
                    r.dst_as,
                    r.src_mask,
                    r.dst_mask,
                    0,
                )
            )
        return header + bytes(record_bytes)
