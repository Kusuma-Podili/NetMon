"""
LLDP (IEEE 802.1AB) and CDP (Cisco Discovery Protocol) Codec
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Implements Link Layer Discovery Protocol TLV extraction and Cisco Discovery Protocol
frame parsing to automatically discover network topology and neighboring ports.
"""

from __future__ import annotations
import struct
import socket
from typing import Dict, Any, List, Optional
from dataclasses import dataclass

from netmonitor.protocols.dpi import mac_to_str

# LLDP Mandatory & Optional TLV Types
LLDP_TLV_END_OF_LLDPDU = 0
LLDP_TLV_CHASSIS_ID = 1
LLDP_TLV_PORT_ID = 2
LLDP_TLV_TIME_TO_LIVE = 3
LLDP_TLV_PORT_DESCRIPTION = 4
LLDP_TLV_SYSTEM_NAME = 5
LLDP_TLV_SYSTEM_DESCRIPTION = 6
LLDP_TLV_SYSTEM_CAPABILITIES = 7
LLDP_TLV_MANAGEMENT_ADDRESS = 8


@dataclass
class LLDPNeighborInfo:
    chassis_id: str = ""
    chassis_id_subtype: int = 4  # 4 = MAC address
    port_id: str = ""
    port_id_subtype: int = 5  # 5 = Interface name
    ttl_seconds: int = 120
    system_name: str = ""
    system_description: str = ""
    port_description: str = ""
    management_ip: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "chassis_id": self.chassis_id,
            "port_id": self.port_id,
            "system_name": self.system_name,
            "port_description": self.port_description,
            "management_ip": self.management_ip,
            "ttl": self.ttl_seconds,
        }


class LLDPCodec:
    """Encodes and decodes IEEE 802.1AB LLDP frames."""

    @classmethod
    def decode(cls, lldp_payload: bytes) -> LLDPNeighborInfo:
        info = LLDPNeighborInfo()
        offset = 0

        while offset + 2 <= len(lldp_payload):
            tlv_header = struct.unpack(">H", lldp_payload[offset : offset + 2])[0]
            offset += 2
            tlv_type = tlv_header >> 9
            tlv_len = tlv_header & 0x01FF

            if tlv_type == LLDP_TLV_END_OF_LLDPDU or offset + tlv_len > len(lldp_payload):
                break

            val_bytes = lldp_payload[offset : offset + tlv_len]
            offset += tlv_len

            if tlv_type == LLDP_TLV_CHASSIS_ID and len(val_bytes) >= 2:
                subtype = val_bytes[0]
                info.chassis_id_subtype = subtype
                if subtype == 4 and len(val_bytes) >= 7:  # MAC address
                    info.chassis_id = mac_to_str(val_bytes[1:7])
                else:
                    info.chassis_id = val_bytes[1:].decode("utf-8", errors="replace")

            elif tlv_type == LLDP_TLV_PORT_ID and len(val_bytes) >= 2:
                subtype = val_bytes[0]
                info.port_id_subtype = subtype
                info.port_id = val_bytes[1:].decode("utf-8", errors="replace")

            elif tlv_type == LLDP_TLV_TIME_TO_LIVE and len(val_bytes) >= 2:
                info.ttl_seconds = struct.unpack(">H", val_bytes[:2])[0]

            elif tlv_type == LLDP_TLV_SYSTEM_NAME:
                info.system_name = val_bytes.decode("utf-8", errors="replace")

            elif tlv_type == LLDP_TLV_SYSTEM_DESCRIPTION:
                info.system_description = val_bytes.decode("utf-8", errors="replace")

            elif tlv_type == LLDP_TLV_PORT_DESCRIPTION:
                info.port_description = val_bytes.decode("utf-8", errors="replace")

            elif tlv_type == LLDP_TLV_MANAGEMENT_ADDRESS and len(val_bytes) >= 6:
                addr_len = val_bytes[0]
                addr_subtype = val_bytes[1]
                if addr_subtype == 1 and addr_len >= 5:  # IPv4
                    info.management_ip = socket.inet_ntoa(val_bytes[2:6])

        return info

    @classmethod
    def encode(cls, info: LLDPNeighborInfo) -> bytes:
        out = bytearray()

        # 1. Chassis ID TLV (Subtype 4: MAC)
        chassis_mac_bytes = bytes.fromhex(info.chassis_id.replace(":", "")) if ":" in info.chassis_id else b"\x00\x11\x22\x33\x44\x55"
        val = bytes([info.chassis_id_subtype]) + chassis_mac_bytes
        out.extend(struct.pack(">H", (LLDP_TLV_CHASSIS_ID << 9) | len(val)))
        out.extend(val)

        # 2. Port ID TLV (Subtype 5: Interface Name)
        val = bytes([info.port_id_subtype]) + info.port_id.encode("utf-8")
        out.extend(struct.pack(">H", (LLDP_TLV_PORT_ID << 9) | len(val)))
        out.extend(val)

        # 3. TTL TLV
        val = struct.pack(">H", info.ttl_seconds)
        out.extend(struct.pack(">H", (LLDP_TLV_TIME_TO_LIVE << 9) | len(val)))
        out.extend(val)

        # 4. System Name TLV
        if info.system_name:
            val = info.system_name.encode("utf-8")
            out.extend(struct.pack(">H", (LLDP_TLV_SYSTEM_NAME << 9) | len(val)))
            out.extend(val)

        # 5. Port Description TLV
        if info.port_description:
            val = info.port_description.encode("utf-8")
            out.extend(struct.pack(">H", (LLDP_TLV_PORT_DESCRIPTION << 9) | len(val)))
            out.extend(val)

        # 6. End of LLDPDU TLV
        out.extend(struct.pack(">H", 0))

        return bytes(out)


class CDPCodec:
    """Decodes Cisco Discovery Protocol frames."""

    @classmethod
    def decode(cls, data: bytes) -> Dict[str, Any]:
        if len(data) < 4:
            return {}
        version, ttl, checksum = struct.unpack(">BBH", data[:4])
        offset = 4
        result: Dict[str, Any] = {"version": version, "ttl": ttl}

        while offset + 4 <= len(data):
            tlv_type, tlv_len = struct.unpack(">HH", data[offset : offset + 4])
            if tlv_len < 4 or offset + tlv_len > len(data):
                break
            val_bytes = data[offset + 4 : offset + tlv_len]
            offset += tlv_len

            if tlv_type == 0x0001:  # Device ID
                result["device_id"] = val_bytes.decode("utf-8", errors="replace")
            elif tlv_type == 0x0003:  # Port ID
                result["port_id"] = val_bytes.decode("utf-8", errors="replace")
            elif tlv_type == 0x0005:  # Software Version
                result["software_version"] = val_bytes.decode("utf-8", errors="replace")
            elif tlv_type == 0x0006:  # Platform
                result["platform"] = val_bytes.decode("utf-8", errors="replace")

        return result
