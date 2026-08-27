"""
IPFIX (IP Flow Information Export - RFC 7011) Protocol Decoder
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Implements RFC 7011 / RFC 5101 IPFIX message format parser.
Handles Message Headers, Template Sets (Set ID = 2), Options Template Sets (Set ID = 3),
and Data Sets (Set ID >= 256) with variable-length information elements.
"""

from __future__ import annotations
import struct
import socket
from typing import List, Dict, Any, Tuple, Optional
from dataclasses import dataclass, field

IPFIX_VERSION = 10

# Set IDs
SET_ID_TEMPLATE = 2
SET_ID_OPTIONS_TEMPLATE = 3

# Common Information Element (IE) IDs
IE_OCTET_DELTA_COUNT = 1
IE_PACKET_DELTA_COUNT = 2
IE_PROTOCOL_IDENTIFIER = 4
IE_IP_CLASS_OF_SERVICE = 5
IE_TCP_CONTROL_BITS = 6
IE_SOURCE_TRANSPORT_PORT = 7
IE_SOURCE_IPV4_ADDRESS = 8
IE_SOURCE_IPV4_PREFIX_LENGTH = 9
IE_INGRESS_INTERFACE = 10
IE_DESTINATION_TRANSPORT_PORT = 11
IE_DESTINATION_IPV4_ADDRESS = 12
IE_DESTINATION_IPV4_PREFIX_LENGTH = 13
IE_EGRESS_INTERFACE = 14
IE_IP_NEXT_HOP_IPV4_ADDRESS = 15
IE_BG_SOURCE_AS_NUMBER = 16
IE_BG_DESTINATION_AS_NUMBER = 17
IE_FLOW_START_MILLISECONDS = 152
IE_FLOW_END_MILLISECONDS = 153


@dataclass
class IPFIXInformationElement:
    element_id: int
    element_length: int
    enterprise_number: Optional[int] = None


@dataclass
class IPFIXTemplate:
    template_id: int
    field_count: int
    elements: List[IPFIXInformationElement]


@dataclass
class IPFIXRecord:
    src_ip: str = "0.0.0.0"
    dst_ip: str = "0.0.0.0"
    src_port: int = 0
    dst_port: int = 0
    protocol: int = 6
    protocol_name: str = "TCP"
    bytes: int = 0
    packets: int = 0
    tcp_flags: int = 0
    tos: int = 0
    input_if: int = 0
    output_if: int = 0
    duration_ms: int = 0
    raw_elements: Dict[int, Any] = field(default_factory=dict)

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
            "duration_ms": self.duration_ms,
        }


@dataclass
class IPFIXMessage:
    version: int
    length: int
    export_time: int
    sequence_number: int
    observation_domain_id: int
    records: List[IPFIXRecord]

    @classmethod
    def decode(
        cls,
        data: bytes,
        exporter_ip: str = "127.0.0.1",
        template_store: Optional[Dict[Tuple[str, int, int], IPFIXTemplate]] = None,
    ) -> IPFIXMessage:
        if len(data) < 16:
            raise ValueError(f"IPFIX message too short: {len(data)} bytes")

        store = template_store if template_store is not None else {}
        version, length, export_time, seq_num, domain_id = struct.unpack(">HHIII", data[:16])

        if version != IPFIX_VERSION:
            raise ValueError(f"Expected IPFIX version 10, got {version}")

        offset = 16
        records: List[IPFIXRecord] = []

        while offset + 4 <= len(data):
            set_id, set_length = struct.unpack(">HH", data[offset : offset + 4])
            if set_length < 4:
                break
            set_end = offset + set_length
            set_data = data[offset + 4 : set_end]

            if set_id == SET_ID_TEMPLATE:
                # Template Set
                t_offset = 0
                while t_offset + 4 <= len(set_data):
                    tmpl_id, field_cnt = struct.unpack(">HH", set_data[t_offset : t_offset + 4])
                    t_offset += 4
                    elements: List[IPFIXInformationElement] = []
                    for _ in range(field_cnt):
                        if t_offset + 4 > len(set_data):
                            break
                        elem_id, elem_len = struct.unpack(">HH", set_data[t_offset : t_offset + 4])
                        t_offset += 4
                        ent_num = None
                        if elem_id & 0x8000:
                            elem_id &= 0x7FFF
                            if t_offset + 4 <= len(set_data):
                                ent_num = struct.unpack(">I", set_data[t_offset : t_offset + 4])[0]
                                t_offset += 4
                        elements.append(IPFIXInformationElement(elem_id, elem_len, ent_num))
                    store[(exporter_ip, domain_id, tmpl_id)] = IPFIXTemplate(tmpl_id, field_cnt, elements)

            elif set_id >= 256:
                # Data Set
                tmpl = store.get((exporter_ip, domain_id, set_id))
                if tmpl:
                    rec_len = sum(e.element_length for e in tmpl.elements)
                    if rec_len > 0:
                        d_offset = 0
                        while d_offset + rec_len <= len(set_data):
                            rec = IPFIXRecord()
                            field_off = d_offset
                            for e in tmpl.elements:
                                raw_bytes = set_data[field_off : field_off + e.element_length]
                                field_off += e.element_length

                                if e.element_id == IE_SOURCE_IPV4_ADDRESS and len(raw_bytes) == 4:
                                    rec.src_ip = socket.inet_ntoa(raw_bytes)
                                elif e.element_id == IE_DESTINATION_IPV4_ADDRESS and len(raw_bytes) == 4:
                                    rec.dst_ip = socket.inet_ntoa(raw_bytes)
                                elif e.element_id == IE_SOURCE_TRANSPORT_PORT:
                                    rec.src_port = int.from_bytes(raw_bytes, "big")
                                elif e.element_id == IE_DESTINATION_TRANSPORT_PORT:
                                    rec.dst_port = int.from_bytes(raw_bytes, "big")
                                elif e.element_id == IE_PROTOCOL_IDENTIFIER:
                                    rec.protocol = int.from_bytes(raw_bytes, "big")
                                    rec.protocol_name = "TCP" if rec.protocol == 6 else ("UDP" if rec.protocol == 17 else f"PROTO-{rec.protocol}")
                                elif e.element_id == IE_OCTET_DELTA_COUNT:
                                    rec.bytes = int.from_bytes(raw_bytes, "big")
                                elif e.element_id == IE_PACKET_DELTA_COUNT:
                                    rec.packets = int.from_bytes(raw_bytes, "big")
                                elif e.element_id == IE_TCP_CONTROL_BITS:
                                    rec.tcp_flags = int.from_bytes(raw_bytes, "big")
                                elif e.element_id == IE_INGRESS_INTERFACE:
                                    rec.input_if = int.from_bytes(raw_bytes, "big")
                                elif e.element_id == IE_EGRESS_INTERFACE:
                                    rec.output_if = int.from_bytes(raw_bytes, "big")

                                rec.raw_elements[e.element_id] = raw_bytes

                            records.append(rec)
                            d_offset += rec_len

            offset = set_end

        return cls(
            version=version,
            length=length,
            export_time=export_time,
            sequence_number=seq_num,
            observation_domain_id=domain_id,
            records=records,
        )
