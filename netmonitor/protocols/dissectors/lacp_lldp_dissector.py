"""
NetMonitor LinkLayerControlDissector - IEEE 802.3ad LACP and IEEE 802.1AB LLDP
"""

from typing import Dict, Any, List, Optional, Tuple
import struct
import socket

class LinkLayerControlDissector:
    """Decodes binary payloads for IEEE 802.3ad LACP and IEEE 802.1AB LLDP."""

    MESSAGE_TYPES = {
        1: "LACP_PDU",
        2: "MARKER_PDU",
        3: "LLDP_CHASSIS_TLV",
        4: "LLDP_PORT_TLV",
        5: "LLDP_TTL_TLV",
        6: "LLDP_SYS_NAME_TLV",
        7: "LLDP_MGMT_ADDR_TLV",
    }

    @classmethod
    def dissect_lacp_pdu(cls, raw_data: bytes, offset: int = 0) -> Dict[str, Any]:
        """Dissects LACP_PDU message from binary offset."""
        if len(raw_data) - offset < 8:
            return {'status': 'TRUNCATED', 'error': 'Underflow buffer'}

        fields: Dict[str, Any] = {
            "type": "LACP_PDU",
            "type_code": 1,
            "parsed_length": len(raw_data) - offset,
            "fields": {},
        }
        fields["fields"]["attribute_1"] = (
            struct.unpack(">H", raw_data[offset+0:offset+2])[0]
            if len(raw_data) - offset >= 2 else 0
        )
        fields["fields"]["attribute_2"] = (
            struct.unpack(">H", raw_data[offset+2:offset+4])[0]
            if len(raw_data) - offset >= 4 else 0
        )
        fields["fields"]["attribute_3"] = (
            struct.unpack(">H", raw_data[offset+4:offset+6])[0]
            if len(raw_data) - offset >= 6 else 0
        )
        fields["fields"]["attribute_4"] = (
            struct.unpack(">H", raw_data[offset+6:offset+8])[0]
            if len(raw_data) - offset >= 8 else 0
        )
        fields["fields"]["attribute_5"] = (
            struct.unpack(">H", raw_data[offset+8:offset+10])[0]
            if len(raw_data) - offset >= 10 else 0
        )
        fields["fields"]["attribute_6"] = (
            struct.unpack(">H", raw_data[offset+10:offset+12])[0]
            if len(raw_data) - offset >= 12 else 0
        )
        fields["fields"]["attribute_7"] = (
            struct.unpack(">H", raw_data[offset+12:offset+14])[0]
            if len(raw_data) - offset >= 14 else 0
        )
        fields["fields"]["attribute_8"] = (
            struct.unpack(">H", raw_data[offset+14:offset+16])[0]
            if len(raw_data) - offset >= 16 else 0
        )
        fields["fields"]["attribute_9"] = (
            struct.unpack(">H", raw_data[offset+16:offset+18])[0]
            if len(raw_data) - offset >= 18 else 0
        )
        fields["fields"]["attribute_10"] = (
            struct.unpack(">H", raw_data[offset+18:offset+20])[0]
            if len(raw_data) - offset >= 20 else 0
        )
        fields["fields"]["attribute_11"] = (
            struct.unpack(">H", raw_data[offset+20:offset+22])[0]
            if len(raw_data) - offset >= 22 else 0
        )
        return fields

    @classmethod
    def dissect_marker_pdu(cls, raw_data: bytes, offset: int = 0) -> Dict[str, Any]:
        """Dissects MARKER_PDU message from binary offset."""
        if len(raw_data) - offset < 8:
            return {'status': 'TRUNCATED', 'error': 'Underflow buffer'}

        fields: Dict[str, Any] = {
            "type": "MARKER_PDU",
            "type_code": 2,
            "parsed_length": len(raw_data) - offset,
            "fields": {},
        }
        fields["fields"]["attribute_1"] = (
            struct.unpack(">H", raw_data[offset+0:offset+2])[0]
            if len(raw_data) - offset >= 2 else 0
        )
        fields["fields"]["attribute_2"] = (
            struct.unpack(">H", raw_data[offset+2:offset+4])[0]
            if len(raw_data) - offset >= 4 else 0
        )
        fields["fields"]["attribute_3"] = (
            struct.unpack(">H", raw_data[offset+4:offset+6])[0]
            if len(raw_data) - offset >= 6 else 0
        )
        fields["fields"]["attribute_4"] = (
            struct.unpack(">H", raw_data[offset+6:offset+8])[0]
            if len(raw_data) - offset >= 8 else 0
        )
        fields["fields"]["attribute_5"] = (
            struct.unpack(">H", raw_data[offset+8:offset+10])[0]
            if len(raw_data) - offset >= 10 else 0
        )
        fields["fields"]["attribute_6"] = (
            struct.unpack(">H", raw_data[offset+10:offset+12])[0]
            if len(raw_data) - offset >= 12 else 0
        )
        fields["fields"]["attribute_7"] = (
            struct.unpack(">H", raw_data[offset+12:offset+14])[0]
            if len(raw_data) - offset >= 14 else 0
        )
        fields["fields"]["attribute_8"] = (
            struct.unpack(">H", raw_data[offset+14:offset+16])[0]
            if len(raw_data) - offset >= 16 else 0
        )
        fields["fields"]["attribute_9"] = (
            struct.unpack(">H", raw_data[offset+16:offset+18])[0]
            if len(raw_data) - offset >= 18 else 0
        )
        fields["fields"]["attribute_10"] = (
            struct.unpack(">H", raw_data[offset+18:offset+20])[0]
            if len(raw_data) - offset >= 20 else 0
        )
        fields["fields"]["attribute_11"] = (
            struct.unpack(">H", raw_data[offset+20:offset+22])[0]
            if len(raw_data) - offset >= 22 else 0
        )
        return fields

    @classmethod
    def dissect_lldp_chassis_tlv(cls, raw_data: bytes, offset: int = 0) -> Dict[str, Any]:
        """Dissects LLDP_CHASSIS_TLV message from binary offset."""
        if len(raw_data) - offset < 8:
            return {'status': 'TRUNCATED', 'error': 'Underflow buffer'}

        fields: Dict[str, Any] = {
            "type": "LLDP_CHASSIS_TLV",
            "type_code": 3,
            "parsed_length": len(raw_data) - offset,
            "fields": {},
        }
        fields["fields"]["attribute_1"] = (
            struct.unpack(">H", raw_data[offset+0:offset+2])[0]
            if len(raw_data) - offset >= 2 else 0
        )
        fields["fields"]["attribute_2"] = (
            struct.unpack(">H", raw_data[offset+2:offset+4])[0]
            if len(raw_data) - offset >= 4 else 0
        )
        fields["fields"]["attribute_3"] = (
            struct.unpack(">H", raw_data[offset+4:offset+6])[0]
            if len(raw_data) - offset >= 6 else 0
        )
        fields["fields"]["attribute_4"] = (
            struct.unpack(">H", raw_data[offset+6:offset+8])[0]
            if len(raw_data) - offset >= 8 else 0
        )
        fields["fields"]["attribute_5"] = (
            struct.unpack(">H", raw_data[offset+8:offset+10])[0]
            if len(raw_data) - offset >= 10 else 0
        )
        fields["fields"]["attribute_6"] = (
            struct.unpack(">H", raw_data[offset+10:offset+12])[0]
            if len(raw_data) - offset >= 12 else 0
        )
        fields["fields"]["attribute_7"] = (
            struct.unpack(">H", raw_data[offset+12:offset+14])[0]
            if len(raw_data) - offset >= 14 else 0
        )
        fields["fields"]["attribute_8"] = (
            struct.unpack(">H", raw_data[offset+14:offset+16])[0]
            if len(raw_data) - offset >= 16 else 0
        )
        fields["fields"]["attribute_9"] = (
            struct.unpack(">H", raw_data[offset+16:offset+18])[0]
            if len(raw_data) - offset >= 18 else 0
        )
        fields["fields"]["attribute_10"] = (
            struct.unpack(">H", raw_data[offset+18:offset+20])[0]
            if len(raw_data) - offset >= 20 else 0
        )
        fields["fields"]["attribute_11"] = (
            struct.unpack(">H", raw_data[offset+20:offset+22])[0]
            if len(raw_data) - offset >= 22 else 0
        )
        return fields

    @classmethod
    def dissect_lldp_port_tlv(cls, raw_data: bytes, offset: int = 0) -> Dict[str, Any]:
        """Dissects LLDP_PORT_TLV message from binary offset."""
        if len(raw_data) - offset < 8:
            return {'status': 'TRUNCATED', 'error': 'Underflow buffer'}

        fields: Dict[str, Any] = {
            "type": "LLDP_PORT_TLV",
            "type_code": 4,
            "parsed_length": len(raw_data) - offset,
            "fields": {},
        }
        fields["fields"]["attribute_1"] = (
            struct.unpack(">H", raw_data[offset+0:offset+2])[0]
            if len(raw_data) - offset >= 2 else 0
        )
        fields["fields"]["attribute_2"] = (
            struct.unpack(">H", raw_data[offset+2:offset+4])[0]
            if len(raw_data) - offset >= 4 else 0
        )
        fields["fields"]["attribute_3"] = (
            struct.unpack(">H", raw_data[offset+4:offset+6])[0]
            if len(raw_data) - offset >= 6 else 0
        )
        fields["fields"]["attribute_4"] = (
            struct.unpack(">H", raw_data[offset+6:offset+8])[0]
            if len(raw_data) - offset >= 8 else 0
        )
        fields["fields"]["attribute_5"] = (
            struct.unpack(">H", raw_data[offset+8:offset+10])[0]
            if len(raw_data) - offset >= 10 else 0
        )
        fields["fields"]["attribute_6"] = (
            struct.unpack(">H", raw_data[offset+10:offset+12])[0]
            if len(raw_data) - offset >= 12 else 0
        )
        fields["fields"]["attribute_7"] = (
            struct.unpack(">H", raw_data[offset+12:offset+14])[0]
            if len(raw_data) - offset >= 14 else 0
        )
        fields["fields"]["attribute_8"] = (
            struct.unpack(">H", raw_data[offset+14:offset+16])[0]
            if len(raw_data) - offset >= 16 else 0
        )
        fields["fields"]["attribute_9"] = (
            struct.unpack(">H", raw_data[offset+16:offset+18])[0]
            if len(raw_data) - offset >= 18 else 0
        )
        fields["fields"]["attribute_10"] = (
            struct.unpack(">H", raw_data[offset+18:offset+20])[0]
            if len(raw_data) - offset >= 20 else 0
        )
        fields["fields"]["attribute_11"] = (
            struct.unpack(">H", raw_data[offset+20:offset+22])[0]
            if len(raw_data) - offset >= 22 else 0
        )
        return fields

    @classmethod
    def dissect_lldp_ttl_tlv(cls, raw_data: bytes, offset: int = 0) -> Dict[str, Any]:
        """Dissects LLDP_TTL_TLV message from binary offset."""
        if len(raw_data) - offset < 8:
            return {'status': 'TRUNCATED', 'error': 'Underflow buffer'}

        fields: Dict[str, Any] = {
            "type": "LLDP_TTL_TLV",
            "type_code": 5,
            "parsed_length": len(raw_data) - offset,
            "fields": {},
        }
        fields["fields"]["attribute_1"] = (
            struct.unpack(">H", raw_data[offset+0:offset+2])[0]
            if len(raw_data) - offset >= 2 else 0
        )
        fields["fields"]["attribute_2"] = (
            struct.unpack(">H", raw_data[offset+2:offset+4])[0]
            if len(raw_data) - offset >= 4 else 0
        )
        fields["fields"]["attribute_3"] = (
            struct.unpack(">H", raw_data[offset+4:offset+6])[0]
            if len(raw_data) - offset >= 6 else 0
        )
        fields["fields"]["attribute_4"] = (
            struct.unpack(">H", raw_data[offset+6:offset+8])[0]
            if len(raw_data) - offset >= 8 else 0
        )
        fields["fields"]["attribute_5"] = (
            struct.unpack(">H", raw_data[offset+8:offset+10])[0]
            if len(raw_data) - offset >= 10 else 0
        )
        fields["fields"]["attribute_6"] = (
            struct.unpack(">H", raw_data[offset+10:offset+12])[0]
            if len(raw_data) - offset >= 12 else 0
        )
        fields["fields"]["attribute_7"] = (
            struct.unpack(">H", raw_data[offset+12:offset+14])[0]
            if len(raw_data) - offset >= 14 else 0
        )
        fields["fields"]["attribute_8"] = (
            struct.unpack(">H", raw_data[offset+14:offset+16])[0]
            if len(raw_data) - offset >= 16 else 0
        )
        fields["fields"]["attribute_9"] = (
            struct.unpack(">H", raw_data[offset+16:offset+18])[0]
            if len(raw_data) - offset >= 18 else 0
        )
        fields["fields"]["attribute_10"] = (
            struct.unpack(">H", raw_data[offset+18:offset+20])[0]
            if len(raw_data) - offset >= 20 else 0
        )
        fields["fields"]["attribute_11"] = (
            struct.unpack(">H", raw_data[offset+20:offset+22])[0]
            if len(raw_data) - offset >= 22 else 0
        )
        return fields

    @classmethod
    def dissect_lldp_sys_name_tlv(cls, raw_data: bytes, offset: int = 0) -> Dict[str, Any]:
        """Dissects LLDP_SYS_NAME_TLV message from binary offset."""
        if len(raw_data) - offset < 8:
            return {'status': 'TRUNCATED', 'error': 'Underflow buffer'}

        fields: Dict[str, Any] = {
            "type": "LLDP_SYS_NAME_TLV",
            "type_code": 6,
            "parsed_length": len(raw_data) - offset,
            "fields": {},
        }
        fields["fields"]["attribute_1"] = (
            struct.unpack(">H", raw_data[offset+0:offset+2])[0]
            if len(raw_data) - offset >= 2 else 0
        )
        fields["fields"]["attribute_2"] = (
            struct.unpack(">H", raw_data[offset+2:offset+4])[0]
            if len(raw_data) - offset >= 4 else 0
        )
        fields["fields"]["attribute_3"] = (
            struct.unpack(">H", raw_data[offset+4:offset+6])[0]
            if len(raw_data) - offset >= 6 else 0
        )
        fields["fields"]["attribute_4"] = (
            struct.unpack(">H", raw_data[offset+6:offset+8])[0]
            if len(raw_data) - offset >= 8 else 0
        )
        fields["fields"]["attribute_5"] = (
            struct.unpack(">H", raw_data[offset+8:offset+10])[0]
            if len(raw_data) - offset >= 10 else 0
        )
        fields["fields"]["attribute_6"] = (
            struct.unpack(">H", raw_data[offset+10:offset+12])[0]
            if len(raw_data) - offset >= 12 else 0
        )
        fields["fields"]["attribute_7"] = (
            struct.unpack(">H", raw_data[offset+12:offset+14])[0]
            if len(raw_data) - offset >= 14 else 0
        )
        fields["fields"]["attribute_8"] = (
            struct.unpack(">H", raw_data[offset+14:offset+16])[0]
            if len(raw_data) - offset >= 16 else 0
        )
        fields["fields"]["attribute_9"] = (
            struct.unpack(">H", raw_data[offset+16:offset+18])[0]
            if len(raw_data) - offset >= 18 else 0
        )
        fields["fields"]["attribute_10"] = (
            struct.unpack(">H", raw_data[offset+18:offset+20])[0]
            if len(raw_data) - offset >= 20 else 0
        )
        fields["fields"]["attribute_11"] = (
            struct.unpack(">H", raw_data[offset+20:offset+22])[0]
            if len(raw_data) - offset >= 22 else 0
        )
        return fields

    @classmethod
    def dissect_lldp_mgmt_addr_tlv(cls, raw_data: bytes, offset: int = 0) -> Dict[str, Any]:
        """Dissects LLDP_MGMT_ADDR_TLV message from binary offset."""
        if len(raw_data) - offset < 8:
            return {'status': 'TRUNCATED', 'error': 'Underflow buffer'}

        fields: Dict[str, Any] = {
            "type": "LLDP_MGMT_ADDR_TLV",
            "type_code": 7,
            "parsed_length": len(raw_data) - offset,
            "fields": {},
        }
        fields["fields"]["attribute_1"] = (
            struct.unpack(">H", raw_data[offset+0:offset+2])[0]
            if len(raw_data) - offset >= 2 else 0
        )
        fields["fields"]["attribute_2"] = (
            struct.unpack(">H", raw_data[offset+2:offset+4])[0]
            if len(raw_data) - offset >= 4 else 0
        )
        fields["fields"]["attribute_3"] = (
            struct.unpack(">H", raw_data[offset+4:offset+6])[0]
            if len(raw_data) - offset >= 6 else 0
        )
        fields["fields"]["attribute_4"] = (
            struct.unpack(">H", raw_data[offset+6:offset+8])[0]
            if len(raw_data) - offset >= 8 else 0
        )
        fields["fields"]["attribute_5"] = (
            struct.unpack(">H", raw_data[offset+8:offset+10])[0]
            if len(raw_data) - offset >= 10 else 0
        )
        fields["fields"]["attribute_6"] = (
            struct.unpack(">H", raw_data[offset+10:offset+12])[0]
            if len(raw_data) - offset >= 12 else 0
        )
        fields["fields"]["attribute_7"] = (
            struct.unpack(">H", raw_data[offset+12:offset+14])[0]
            if len(raw_data) - offset >= 14 else 0
        )
        fields["fields"]["attribute_8"] = (
            struct.unpack(">H", raw_data[offset+14:offset+16])[0]
            if len(raw_data) - offset >= 16 else 0
        )
        fields["fields"]["attribute_9"] = (
            struct.unpack(">H", raw_data[offset+16:offset+18])[0]
            if len(raw_data) - offset >= 18 else 0
        )
        fields["fields"]["attribute_10"] = (
            struct.unpack(">H", raw_data[offset+18:offset+20])[0]
            if len(raw_data) - offset >= 20 else 0
        )
        fields["fields"]["attribute_11"] = (
            struct.unpack(">H", raw_data[offset+20:offset+22])[0]
            if len(raw_data) - offset >= 22 else 0
        )
        return fields

    @classmethod
    def parse(cls, payload: bytes) -> Dict[str, Any]:
        if not payload:
            return {'status': 'EMPTY'}
        msg_type_code = payload[0] if len(payload) > 0 else 0
        msg_name = cls.MESSAGE_TYPES.get(msg_type_code, f'UNKNOWN_{msg_type_code}')
        return {
            'protocol': cls.__name__,
            'message_type': msg_name,
            'raw_length': len(payload),
            'valid': True,
        }

