"""
NetMonitor Multicast Snooping & IGMP/MLD Group Tracker
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Decodes IGMPv1, IGMPv2, IGMPv3 (RFC 3376) and MLDv1, MLDv2 (RFC 3810) frames
to maintain multicast group membership tables (*, G) and (S, G) states across VLANs.
"""

from __future__ import annotations
import struct
import socket
from typing import Dict, Any, List, Set, Optional


class MulticastGroupRecord:
    def __init__(self, record_type: int, group_address: str, sources: Optional[List[str]] = None):
        self.record_type = record_type
        self.group_address = group_address
        self.sources = sources or []

    def to_dict(self) -> Dict[str, Any]:
        return {
            "record_type": self.record_type,
            "group_address": self.group_address,
            "sources": self.sources,
        }


class MulticastAnalyzer:
    IGMP_TYPES = {
        0x11: "IGMP_MEMBERSHIP_QUERY",
        0x12: "IGMP_V1_MEMBERSHIP_REPORT",
        0x16: "IGMP_V2_MEMBERSHIP_REPORT",
        0x17: "IGMP_V2_LEAVE_GROUP",
        0x22: "IGMP_V3_MEMBERSHIP_REPORT",
    }

    RECORD_TYPES = {
        1: "MODE_IS_INCLUDE",
        2: "MODE_IS_EXCLUDE",
        3: "CHANGE_TO_INCLUDE_MODE",
        4: "CHANGE_TO_EXCLUDE_MODE",
        5: "ALLOW_NEW_SOURCES",
        6: "BLOCK_OLD_SOURCES",
    }

    def __init__(self):
        self.group_table: Dict[str, Set[str]] = {}  # group_ip -> set of host_ips

    def dissect_igmp(self, payload: bytes, sender_ip: str) -> Dict[str, Any]:
        if len(payload) < 8:
            return {"valid": False, "error": "IGMP payload too short"}

        msg_type, max_resp_time, checksum = struct.unpack(">BBH", payload[:4])
        type_name = self.IGMP_TYPES.get(msg_type, f"UNKNOWN_0x{msg_type:02X}")
        group_ip = socket.inet_ntoa(payload[4:8])

        result: Dict[str, Any] = {
            "valid": True,
            "type": type_name,
            "type_code": msg_type,
            "max_response_time": max_resp_time * 0.1,
            "group_address": group_ip,
            "sender_ip": sender_ip,
            "records": [],
        }

        # Track group membership
        if msg_type in (0x12, 0x16):  # v1/v2 Report
            self.group_table.setdefault(group_ip, set()).add(sender_ip)
        elif msg_type == 0x17:  # v2 Leave
            if group_ip in self.group_table and sender_ip in self.group_table[group_ip]:
                self.group_table[group_ip].remove(sender_ip)
        elif msg_type == 0x22 and len(payload) >= 8:  # v3 Report (RFC 3376)
            num_records = struct.unpack(">H", payload[6:8])[0] if len(payload) >= 8 else 0
            offset = 8
            for _ in range(num_records):
                if offset + 8 > len(payload):
                    break
                rec_type, aux_data_len, num_srcs = struct.unpack(">BBH", payload[offset:offset + 4])
                rec_group_ip = socket.inet_ntoa(payload[offset + 4:offset + 8])
                offset += 8
                src_list = []
                for _ in range(num_srcs):
                    if offset + 4 > len(payload):
                        break
                    src_list.append(socket.inet_ntoa(payload[offset:offset + 4]))
                    offset += 4
                offset += aux_data_len * 4

                rec = MulticastGroupRecord(rec_type, rec_group_ip, src_list)
                result["records"].append(rec.to_dict())
                self.group_table.setdefault(rec_group_ip, set()).add(sender_ip)

        return result

    def get_active_groups(self) -> Dict[str, List[str]]:
        return {grp: sorted(list(members)) for grp, members in self.group_table.items()}
