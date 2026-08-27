"""
NetFlow Version 9 Protocol Decoder (RFC 3954)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Implements dynamic template-based FlowSet parsing for NetFlow v9.
Handles Template FlowSets (ID=0), Options Template FlowSets (ID=1),
and Data FlowSets (ID >= 256) with field type conversion.
"""

from __future__ import annotations
import struct
import socket
from typing import List, Dict, Any, Tuple, Optional
from dataclasses import dataclass, field

from netmonitor.protocols.netflow_v5 import PROTOCOL_MAP

# RFC 3954 Standard Field Type IDs
FIELD_IN_BYTES = 1
FIELD_IN_PKTS = 2
FIELD_FLOWS = 3
FIELD_PROTOCOL = 4
FIELD_SRC_TOS = 5
FIELD_TCP_FLAGS = 6
FIELD_L4_SRC_PORT = 7
FIELD_IPV4_SRC_ADDR = 8
FIELD_SRC_MASK = 9
FIELD_INPUT_SNMP = 10
FIELD_L4_DST_PORT = 11
FIELD_IPV4_DST_ADDR = 12
FIELD_DST_MASK = 13
FIELD_OUTPUT_SNMP = 14
FIELD_IPV4_NEXT_HOP = 15
FIELD_SRC_AS = 16
FIELD_DST_AS = 17
FIELD_BGP_IPV4_NEXT_HOP = 18
FIELD_LAST_SWITCHED = 21
FIELD_FIRST_SWITCHED = 22
FIELD_OUT_BYTES = 23
FIELD_OUT_PKTS = 24
FIELD_IPV6_SRC_ADDR = 27
FIELD_IPV6_DST_ADDR = 28
FIELD_IPV6_SRC_MASK = 29
FIELD_IPV6_DST_MASK = 30
FIELD_ICMP_TYPE = 32
FIELD_SAMPLING_INTERVAL = 34
FIELD_SAMPLING_ALGORITHM = 35
FIELD_FLOW_ACTIVE_TIMEOUT = 36
FIELD_FLOW_INACTIVE_TIMEOUT = 37
FIELD_ENGINE_TYPE = 38
FIELD_ENGINE_ID = 39
FIELD_TOTAL_BYTES_EXP = 40
FIELD_TOTAL_PKTS_EXP = 41
FIELD_TOTAL_FLOWS_EXP = 42
FIELD_SRC_MAC = 56
FIELD_DST_MAC = 57
FIELD_SRC_VLAN = 58
FIELD_DST_VLAN = 59
FIELD_IP_PROTOCOL_VERSION = 60
FIELD_DIRECTION = 61
FIELD_IPV6_NEXT_HOP = 62
FIELD_BGP_IPV6_NEXT_HOP = 63
FIELD_IPV6_OPTION_HEADERS = 64


@dataclass
class TemplateField:
    field_type: int
    field_length: int


@dataclass
class FlowTemplate:
    template_id: int
    field_count: int
    fields: List[TemplateField]


class NetFlowV9TemplateCache:
    """Stores active templates keyed by (exporter_ip, source_id, template_id)."""

    def __init__(self):
        self._cache: Dict[Tuple[str, int, int], FlowTemplate] = {}

    def set_template(self, exporter_ip: str, source_id: int, template: FlowTemplate) -> None:
        self._cache[(exporter_ip, source_id, template.template_id)] = template

    def get_template(self, exporter_ip: str, source_id: int, template_id: int) -> Optional[FlowTemplate]:
        return self._cache.get((exporter_ip, source_id, template_id))


_global_template_cache = NetFlowV9TemplateCache()


@dataclass
class NetFlowV9Record:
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
    first_switched_ms: int = 0
    last_switched_ms: int = 0
    src_as: int = 0
    dst_as: int = 0
    raw_fields: Dict[int, Any] = field(default_factory=dict)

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
            "duration_ms": max(0, self.last_switched_ms - self.first_switched_ms),
            "src_as": self.src_as,
            "dst_as": self.dst_as,
        }


@dataclass
class NetFlowV9Packet:
    version: int
    count: int
    sys_uptime_ms: int
    unix_secs: int
    package_sequence: int
    source_id: int
    records: List[NetFlowV9Record]
    templates_parsed: int = 0

    @classmethod
    def decode(
        cls,
        data: bytes,
        exporter_ip: str = "127.0.0.1",
        cache: Optional[NetFlowV9TemplateCache] = None,
    ) -> NetFlowV9Packet:
        if len(data) < 20:
            raise ValueError(f"NetFlow v9 packet too short: {len(data)} bytes")

        # Unpack 20-byte header: >HHIIII
        version, count, sys_uptime_ms, unix_secs, pkg_seq, source_id = struct.unpack(">HHIIII", data[:20])
        if version != 9:
            raise ValueError(f"Expected NetFlow v9, got version {version}")

        template_cache = cache or _global_template_cache
        offset = 20
        records: List[NetFlowV9Record] = []
        templates_parsed = 0

        while offset + 4 <= len(data):
            flowset_id, flowset_length = struct.unpack(">HH", data[offset : offset + 4])
            if flowset_length < 4:
                break
            flowset_end = offset + flowset_length
            flowset_data = data[offset + 4 : flowset_end]

            if flowset_id == 0:
                # Template FlowSet
                t_offset = 0
                while t_offset + 4 <= len(flowset_data):
                    template_id, field_count = struct.unpack(">HH", flowset_data[t_offset : t_offset + 4])
                    t_offset += 4
                    fields: List[TemplateField] = []
                    for _ in range(field_count):
                        if t_offset + 4 > len(flowset_data):
                            break
                        f_type, f_len = struct.unpack(">HH", flowset_data[t_offset : t_offset + 4])
                        t_offset += 4
                        fields.append(TemplateField(f_type, f_len))
                    tmpl = FlowTemplate(template_id, field_count, fields)
                    template_cache.set_template(exporter_ip, source_id, tmpl)
                    templates_parsed += 1

            elif flowset_id == 1:
                # Options Template FlowSet (Skip parsing options scope)
                pass

            elif flowset_id >= 256:
                # Data FlowSet
                tmpl = template_cache.get_template(exporter_ip, source_id, flowset_id)
                if tmpl:
                    record_len = sum(f.field_length for f in tmpl.fields)
                    if record_len > 0:
                        d_offset = 0
                        while d_offset + record_len <= len(flowset_data):
                            rec = NetFlowV9Record()
                            field_offset = d_offset
                            for f in tmpl.fields:
                                raw_val = flowset_data[field_offset : field_offset + f.field_length]
                                field_offset += f.field_length

                                if f.field_type == FIELD_IPV4_SRC_ADDR and len(raw_val) == 4:
                                    rec.src_ip = socket.inet_ntoa(raw_val)
                                elif f.field_type == FIELD_IPV4_DST_ADDR and len(raw_val) == 4:
                                    rec.dst_ip = socket.inet_ntoa(raw_val)
                                elif f.field_type == FIELD_L4_SRC_PORT:
                                    rec.src_port = int.from_bytes(raw_val, "big")
                                elif f.field_type == FIELD_L4_DST_PORT:
                                    rec.dst_port = int.from_bytes(raw_val, "big")
                                elif f.field_type == FIELD_PROTOCOL:
                                    rec.protocol = int.from_bytes(raw_val, "big")
                                    rec.protocol_name = PROTOCOL_MAP.get(rec.protocol, f"PROTO-{rec.protocol}")
                                elif f.field_type in (FIELD_IN_BYTES, FIELD_OUT_BYTES):
                                    rec.bytes = int.from_bytes(raw_val, "big")
                                elif f.field_type in (FIELD_IN_PKTS, FIELD_OUT_PKTS):
                                    rec.packets = int.from_bytes(raw_val, "big")
                                elif f.field_type == FIELD_TCP_FLAGS:
                                    rec.tcp_flags = int.from_bytes(raw_val, "big")
                                elif f.field_type == FIELD_SRC_TOS:
                                    rec.tos = int.from_bytes(raw_val, "big")
                                elif f.field_type == FIELD_INPUT_SNMP:
                                    rec.input_if = int.from_bytes(raw_val, "big")
                                elif f.field_type == FIELD_OUTPUT_SNMP:
                                    rec.output_if = int.from_bytes(raw_val, "big")
                                elif f.field_type == FIELD_FIRST_SWITCHED:
                                    rec.first_switched_ms = int.from_bytes(raw_val, "big")
                                elif f.field_type == FIELD_LAST_SWITCHED:
                                    rec.last_switched_ms = int.from_bytes(raw_val, "big")
                                elif f.field_type == FIELD_SRC_AS:
                                    rec.src_as = int.from_bytes(raw_val, "big")
                                elif f.field_type == FIELD_DST_AS:
                                    rec.dst_as = int.from_bytes(raw_val, "big")

                                rec.raw_fields[f.field_type] = raw_val

                            records.append(rec)
                            d_offset += record_len

            offset = flowset_end

        return cls(
            version=version,
            count=count,
            sys_uptime_ms=sys_uptime_ms,
            unix_secs=unix_secs,
            package_sequence=pkg_seq,
            source_id=source_id,
            records=records,
            templates_parsed=templates_parsed,
        )
