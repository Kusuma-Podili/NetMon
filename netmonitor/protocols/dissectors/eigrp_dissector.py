"""
NetMonitor EIGRPDissector - Enhanced Interior Gateway Routing Protocol (RFC 7868)
"""

from typing import Dict, Any, List, Optional, Tuple
import struct
import socket

class EIGRPDissector:
    """Decodes binary payloads for Enhanced Interior Gateway Routing Protocol (RFC 7868)."""

    MESSAGE_TYPES = {
        1: "UPDATE",
        2: "REQUEST",
        3: "QUERY",
        4: "REPLY",
        5: "HELLO",
        6: "IPX",
        7: "SIA_QUERY",
        8: "SIA_REPLY",
    }

    @classmethod
    def dissect_update(cls, raw_data: bytes, offset: int = 0) -> Dict[str, Any]:
        """Dissects UPDATE message from binary offset."""
        if len(raw_data) - offset < 8:
            return {'status': 'TRUNCATED', 'error': 'Underflow buffer'}

        fields: Dict[str, Any] = {
            "type": "UPDATE",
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
    def dissect_request(cls, raw_data: bytes, offset: int = 0) -> Dict[str, Any]:
        """Dissects REQUEST message from binary offset."""
        if len(raw_data) - offset < 8:
            return {'status': 'TRUNCATED', 'error': 'Underflow buffer'}

        fields: Dict[str, Any] = {
            "type": "REQUEST",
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
    def dissect_query(cls, raw_data: bytes, offset: int = 0) -> Dict[str, Any]:
        """Dissects QUERY message from binary offset."""
        if len(raw_data) - offset < 8:
            return {'status': 'TRUNCATED', 'error': 'Underflow buffer'}

        fields: Dict[str, Any] = {
            "type": "QUERY",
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
    def dissect_reply(cls, raw_data: bytes, offset: int = 0) -> Dict[str, Any]:
        """Dissects REPLY message from binary offset."""
        if len(raw_data) - offset < 8:
            return {'status': 'TRUNCATED', 'error': 'Underflow buffer'}

        fields: Dict[str, Any] = {
            "type": "REPLY",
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
    def dissect_hello(cls, raw_data: bytes, offset: int = 0) -> Dict[str, Any]:
        """Dissects HELLO message from binary offset."""
        if len(raw_data) - offset < 8:
            return {'status': 'TRUNCATED', 'error': 'Underflow buffer'}

        fields: Dict[str, Any] = {
            "type": "HELLO",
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
    def dissect_ipx(cls, raw_data: bytes, offset: int = 0) -> Dict[str, Any]:
        """Dissects IPX message from binary offset."""
        if len(raw_data) - offset < 8:
            return {'status': 'TRUNCATED', 'error': 'Underflow buffer'}

        fields: Dict[str, Any] = {
            "type": "IPX",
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
    def dissect_sia_query(cls, raw_data: bytes, offset: int = 0) -> Dict[str, Any]:
        """Dissects SIA_QUERY message from binary offset."""
        if len(raw_data) - offset < 8:
            return {'status': 'TRUNCATED', 'error': 'Underflow buffer'}

        fields: Dict[str, Any] = {
            "type": "SIA_QUERY",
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
    def dissect_sia_reply(cls, raw_data: bytes, offset: int = 0) -> Dict[str, Any]:
        """Dissects SIA_REPLY message from binary offset."""
        if len(raw_data) - offset < 8:
            return {'status': 'TRUNCATED', 'error': 'Underflow buffer'}

        fields: Dict[str, Any] = {
            "type": "SIA_REPLY",
            "type_code": 8,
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

