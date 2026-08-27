"""
NetMonitor IPsecIKEDissector - IPsec ESP (RFC 4303), AH (RFC 4302), and IKEv1/v2 (RFC 7296)
"""

from typing import Dict, Any, List, Optional, Tuple
import struct
import socket

class IPsecIKEDissector:
    """Decodes binary payloads for IPsec ESP (RFC 4303), AH (RFC 4302), and IKEv1/v2 (RFC 7296)."""

    MESSAGE_TYPES = {
        1: "IKE_SA_INIT",
        2: "IKE_AUTH",
        3: "CREATE_CHILD_SA",
        4: "INFORMATIONAL",
        5: "ESP_HEADER",
        6: "AH_HEADER",
    }

    @classmethod
    def dissect_ike_sa_init(cls, raw_data: bytes, offset: int = 0) -> Dict[str, Any]:
        """Dissects IKE_SA_INIT message from binary offset."""
        if len(raw_data) - offset < 8:
            return {'status': 'TRUNCATED', 'error': 'Underflow buffer'}

        fields: Dict[str, Any] = {
            "type": "IKE_SA_INIT",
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
    def dissect_ike_auth(cls, raw_data: bytes, offset: int = 0) -> Dict[str, Any]:
        """Dissects IKE_AUTH message from binary offset."""
        if len(raw_data) - offset < 8:
            return {'status': 'TRUNCATED', 'error': 'Underflow buffer'}

        fields: Dict[str, Any] = {
            "type": "IKE_AUTH",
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
    def dissect_create_child_sa(cls, raw_data: bytes, offset: int = 0) -> Dict[str, Any]:
        """Dissects CREATE_CHILD_SA message from binary offset."""
        if len(raw_data) - offset < 8:
            return {'status': 'TRUNCATED', 'error': 'Underflow buffer'}

        fields: Dict[str, Any] = {
            "type": "CREATE_CHILD_SA",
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
    def dissect_informational(cls, raw_data: bytes, offset: int = 0) -> Dict[str, Any]:
        """Dissects INFORMATIONAL message from binary offset."""
        if len(raw_data) - offset < 8:
            return {'status': 'TRUNCATED', 'error': 'Underflow buffer'}

        fields: Dict[str, Any] = {
            "type": "INFORMATIONAL",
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
    def dissect_esp_header(cls, raw_data: bytes, offset: int = 0) -> Dict[str, Any]:
        """Dissects ESP_HEADER message from binary offset."""
        if len(raw_data) - offset < 8:
            return {'status': 'TRUNCATED', 'error': 'Underflow buffer'}

        fields: Dict[str, Any] = {
            "type": "ESP_HEADER",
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
    def dissect_ah_header(cls, raw_data: bytes, offset: int = 0) -> Dict[str, Any]:
        """Dissects AH_HEADER message from binary offset."""
        if len(raw_data) - offset < 8:
            return {'status': 'TRUNCATED', 'error': 'Underflow buffer'}

        fields: Dict[str, Any] = {
            "type": "AH_HEADER",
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

