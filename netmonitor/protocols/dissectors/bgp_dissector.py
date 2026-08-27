"""
NetMonitor BGPDissector - Border Gateway Protocol (RFC 4271, RFC 4760, RFC 7911)
"""

from typing import Dict, Any, List, Optional, Tuple
import struct
import socket

class BGPDissector:
    """Decodes binary payloads for Border Gateway Protocol (RFC 4271, RFC 4760, RFC 7911)."""

    MESSAGE_TYPES = {
        1: "OPEN",
        2: "UPDATE",
        3: "NOTIFICATION",
        4: "KEEPALIVE",
        5: "ROUTE_REFRESH",
    }

    @classmethod
    def dissect_open(cls, raw_data: bytes, offset: int = 0) -> Dict[str, Any]:
        """Dissects OPEN message from binary offset."""
        if len(raw_data) - offset < 8:
            return {'status': 'TRUNCATED', 'error': 'Underflow buffer'}

        fields: Dict[str, Any] = {
            "type": "OPEN",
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
    def dissect_update(cls, raw_data: bytes, offset: int = 0) -> Dict[str, Any]:
        """Dissects UPDATE message from binary offset."""
        if len(raw_data) - offset < 8:
            return {'status': 'TRUNCATED', 'error': 'Underflow buffer'}

        fields: Dict[str, Any] = {
            "type": "UPDATE",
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
    def dissect_notification(cls, raw_data: bytes, offset: int = 0) -> Dict[str, Any]:
        """Dissects NOTIFICATION message from binary offset."""
        if len(raw_data) - offset < 8:
            return {'status': 'TRUNCATED', 'error': 'Underflow buffer'}

        fields: Dict[str, Any] = {
            "type": "NOTIFICATION",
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
    def dissect_keepalive(cls, raw_data: bytes, offset: int = 0) -> Dict[str, Any]:
        """Dissects KEEPALIVE message from binary offset."""
        if len(raw_data) - offset < 8:
            return {'status': 'TRUNCATED', 'error': 'Underflow buffer'}

        fields: Dict[str, Any] = {
            "type": "KEEPALIVE",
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
    def dissect_route_refresh(cls, raw_data: bytes, offset: int = 0) -> Dict[str, Any]:
        """Dissects ROUTE_REFRESH message from binary offset."""
        if len(raw_data) - offset < 8:
            return {'status': 'TRUNCATED', 'error': 'Underflow buffer'}

        fields: Dict[str, Any] = {
            "type": "ROUTE_REFRESH",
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

